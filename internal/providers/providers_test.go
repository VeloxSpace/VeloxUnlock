package providers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func TestProbeCountsAndPresetValidation(t *testing.T) {
	all, err := SelectProbes("all")
	if err != nil || len(all) != 58 {
		t.Fatalf("expected 58 probes, got %d err=%v", len(all), err)
	}
	ai, err := SelectProbes("ai")
	if err != nil || len(ai) != 16 {
		t.Fatalf("expected 16 ai probes, got %d err=%v", len(ai), err)
	}
	gl, err := SelectProbes("global")
	if err != nil || len(gl) != 22 {
		t.Fatalf("expected 22 global probes, got %d err=%v", len(gl), err)
	}
	ap, err := SelectProbes("asia")
	if err != nil || len(ap) != 20 {
		t.Fatalf("expected 20 asia probes, got %d err=%v", len(ap), err)
	}
	jp, err := SelectProbes("jp")
	if err != nil || len(jp) < 6 {
		t.Fatalf("expected >=6 jp probes, got %d err=%v", len(jp), err)
	}
	tw, err := SelectProbes("tw")
	if err != nil || len(tw) < 4 {
		t.Fatalf("expected >=4 tw probes, got %d err=%v", len(tw), err)
	}
	ip, err := SelectProbes("ip")
	if err != nil || len(ip) != 0 {
		t.Fatalf("expected 0 probes for ip preset, got %d err=%v", len(ip), err)
	}

	// Invalid presets MUST return explicit error listing valid values.
	for _, bad := range []string{"", "bogus", "ai,bogus", "jp,nope"} {
		if _, err := SelectProbes(bad); err == nil || !strings.Contains(err.Error(), "valid values") {
			t.Fatalf("expected validation error for preset %q, got %v", bad, err)
		}
	}
}

func TestMakeCFTraceProbeReturnsReachableLow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			_, _ = w.Write([]byte("ip=198.51.100.1\nloc=US\nwarp=off\n"))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html>Homepage</html>"))
	}))
	defer srv.Close()

	client := core.NewClient(nil, "auto", "", 2*time.Second, 0, false)
	defer client.Close()

	probe := makeCFTraceProbe("grok", "ai", "", "Grok (xAI)", srv.URL+"/", core.SanctionsRestricted, nil, "", "", true, true)
	res := probe.Run(context.Background(), client)
	if res.Status != core.StatusReachable || res.Confidence != core.ConfidenceLow || !strings.Contains(res.Evidence, "method=homepage/cf-trace") {
		t.Fatalf("expected REACHABLE/low with method=homepage/cf-trace, got %+v", res)
	}
	if res.IPVersion != "v4" {
		t.Fatalf("expected IPVersion=v4 on direct loopback, got %q", res.IPVersion)
	}
}

func TestReachableExcludedFromUnlockCountsAndScores(t *testing.T) {
	results := []core.Result{
		{ID: "abema", Group: "asia", Name: "AbemaTV (JP)", Status: core.StatusUnlocked, Region: "JP", Confidence: core.ConfidenceHigh},
		{ID: "grok", Group: "ai", Name: "Grok (xAI)", Status: core.StatusReachable, Confidence: core.ConfidenceLow, Evidence: "method=homepage/cf-trace; http=200"},
		{ID: "niconico", Group: "asia", Name: "NicoNico (JP)", Status: core.StatusReachable, Confidence: core.ConfidenceLow, Evidence: "method=homepage/cf-trace; http=200"},
	}
	a := core.Analyze(core.IPInfo{GeoCountry: "JP", CFLoc: "JP", CFWarp: "off"}, results)
	if a.Counts.Unlocked != 1 || a.Counts.Reachable != 2 {
		t.Fatalf("expected 1 unlocked and 2 reachable, got %+v", a.Counts)
	}
	if a.Scores.Asia == nil || *a.Scores.Asia != 100 {
		t.Fatalf("expected REACHABLE excluded from asia score (100), got %v", a.Scores.Asia)
	}
	if a.Scores.AI != nil {
		t.Fatalf("expected AI score nil when only REACHABLE probes exist, got %v", *a.Scores.AI)
	}
}

func TestAIEvaluators(t *testing.T) {
	gpt := EvalChatGPT(
		&core.Response{Body: "loc=US\nwarp=plus\n"},
		&core.Response{Status: 200, Body: "ChatGPT", Headers: http.Header{}},
		&core.Response{Status: 200, Body: `{"status":"normal"}`, Headers: http.Header{}},
		&core.Response{Status: 401, Body: `{"error":{"code":"invalid_api_key"}}`, Headers: http.Header{}},
	)
	if gpt.Status != core.StatusUnlocked || gpt.Region != "US" {
		t.Fatalf("unexpected ChatGPT full: %+v", gpt)
	}

	h := http.Header{}
	h.Set("cf-mitigated", "challenge")
	cl := EvalClaude(
		&core.Response{Body: "loc=JP\n"},
		&core.Response{Status: 403, Headers: h, Body: "cf-turnstile"},
		&core.Response{Status: 401, Body: "authentication_error", Headers: http.Header{}},
	)
	if cl.Status != core.StatusPartial || cl.Region != "JP" {
		t.Fatalf("unexpected Claude partial: %+v", cl)
	}

	gem := EvalGemini(
		&core.Response{Status: 200, Body: `[[,2,1,200,"USA"]]`, FinalURL: "https://gemini.google.com/?hl=en"},
		&core.Response{Status: 400, Body: "API key not valid"},
	)
	if gem.Status != core.StatusUnlocked || gem.Region != "US" {
		t.Fatalf("unexpected Gemini US: %+v", gem)
	}

	gemHK := EvalGemini(
		&core.Response{Status: 200, Body: `[[,2,1,200,"HKG"]]`, FinalURL: "https://gemini.google.com/?hl=en"},
		nil,
	)
	if gemHK.Status != core.StatusRegionBlock || gemHK.Region != "HK" {
		t.Fatalf("unexpected Gemini HK: %+v", gemHK)
	}

	if r := EvalCopilot(&core.Response{Status: 200, Body: `{"regionCode":"us"}`}); r.Status != core.StatusUnlocked || r.Region != "US" {
		t.Fatalf("unexpected Copilot: %+v", r)
	}
	lh := http.Header{}
	lh.Set("Location", "/")
	if r := EvalCopilot(&core.Response{Status: 302, Headers: lh}); r.Status != core.StatusIPBlocked {
		t.Fatalf("expected Copilot IP blocked, got %+v", r)
	}
}

func TestStreamingEvaluatorsAndInvalidPublicCredentials(t *testing.T) {
	nf := EvalNetflix(
		&core.Response{Status: 200, FinalURL: "https://www.netflix.com/jp/title/70143836", Body: "ok"},
		&core.Response{Status: 200, FinalURL: "https://www.netflix.com/jp/title/81280792", Body: "ok"},
		&core.Response{Status: 200, FinalURL: "https://www.netflix.com/jp/title/80018499", Body: "ok"},
	)
	if nf.Status != core.StatusUnlocked || nf.Region != "JP" || nf.Confidence != core.ConfidenceHigh {
		t.Fatalf("unexpected Netflix: %+v", nf)
	}

	dp := EvalDisneyPlus(&core.Response{
		Status: 200,
		Body:   `{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"JP"}}}}}`,
	}, nil)
	if dp.Status != core.StatusUnlocked || dp.Region != "JP" {
		t.Fatalf("unexpected Disney+: %+v", dp)
	}
	if dpBad := EvalDisneyPlus(&core.Response{Status: 401, Body: `{"errors":[{"code":"invalid_token"}]}`}, nil); dpBad.Status != core.StatusError {
		t.Fatalf("expected ERROR for invalid Disney public token, got %+v", dpBad)
	}

	if sp := EvalSpotify(&core.Response{Status: 200, Body: `{"status":311,"country":"US","is_country_launched":true}`}); sp.Status != core.StatusUnlocked || sp.Region != "US" {
		t.Fatalf("unexpected Spotify: %+v", sp)
	}
	if spBad := EvalSpotify(&core.Response{Status: 401, Body: `{"error":"invalid_key"}`}); spBad.Status != core.StatusError {
		t.Fatalf("expected ERROR for invalid Spotify public key, got %+v", spBad)
	}
	if spUnk := EvalSpotify(&core.Response{Status: 200, Body: `{}`}); spUnk.Status != core.StatusError {
		t.Fatalf("expected ERROR for unexpected Spotify schema, got %+v", spUnk)
	}

	if dz := EvalDazn(&core.Response{Status: 200, Body: `{"region":{"isAllowed":true,"geolocatedCountry":"jp"}}`}); dz.Status != core.StatusUnlocked || dz.Region != "JP" {
		t.Fatalf("unexpected DAZN: %+v", dz)
	}
	if yt := EvalYouTubePremium(&core.Response{Status: 200, Body: `{"INNERTUBE_CONTEXT_GL":"CN"}`}); yt.Status != core.StatusRegionBlock || yt.Region != "CN" {
		t.Fatalf("expected YouTube CN geo-shift, got %+v", yt)
	}
}
