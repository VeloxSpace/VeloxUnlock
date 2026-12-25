package providers

import (
	"testing"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func TestGeminiAPIVerdictOutranksWeb(t *testing.T) {
	webUS := &core.Response{Status: 200, Body: `[[,2,1,200,"USA"]]`, FinalURL: "https://gemini.google.com/?hl=en"}
	// RN false-positive: web 200 + US region but API geo-blocked => REGION, never UNLOCK.
	r := EvalGemini(webUS, &core.Response{Status: 400, Body: "User location is not supported for the API use."})
	if r.Status != core.StatusRegionBlock {
		t.Fatalf("web200+api-blocked must be REGION_BLOCK, got %+v", r)
	}
	// Web failed, API location allowed => PARTIAL (API only, same as web-blocked shape).
	r = EvalGemini(nil, &core.Response{Status: 400, Body: `{"error":{"status":"API_KEY_INVALID"}}`})
	if r.Status != core.StatusPartial {
		t.Fatalf("web-fail+api-ok must be PARTIAL, got %+v", r)
	}
	// Both failed => ERROR labelled network error.
	r = EvalGemini(nil, nil)
	if r.Status != core.StatusError {
		t.Fatalf("double failure must be ERROR, got %+v", r)
	}
	// Web 200 but API unverified => PARTIAL, not UNLOCK.
	r = EvalGemini(webUS, nil)
	if r.Status != core.StatusPartial {
		t.Fatalf("web-only must be PARTIAL, got %+v", r)
	}
	// Both good => UNLOCK.
	r = EvalGemini(webUS, &core.Response{Status: 400, Body: "API key not valid"})
	if r.Status != core.StatusUnlocked || r.Region != "US" {
		t.Fatalf("web+api ok must be UNLOCKED US, got %+v", r)
	}
}

func TestGooglePlayEval(t *testing.T) {
	if r := EvalGooglePlay(&core.Response{Status: 200, Body: `[[,2,1,200,"JPN"]]`}); r.Status != core.StatusUnlocked || r.Region != "JP" {
		t.Fatalf("play JP: %+v", r)
	}
	if r := EvalGooglePlay(&core.Response{Status: 200, Body: `<html>store</html>`}); r.Status != core.StatusReachable || r.Confidence != core.ConfidenceLow {
		t.Fatalf("play homepage-only must be REACHABLE/low: %+v", r)
	}
	if r := EvalGooglePlay(&core.Response{Status: 200, Body: `[[,2,1,200,"CHN"]]`}); r.Status != core.StatusRegionBlock {
		t.Fatalf("play CN must be REGION_BLOCK: %+v", r)
	}
	if r := EvalGooglePlay(nil); r.Status != core.StatusError {
		t.Fatalf("play nil must be ERROR: %+v", r)
	}
}

func TestJPFalseNegativeEvals(t *testing.T) {
	// Abema field variants / allowed flag / bare 200.
	if r := EvalAbema(&core.Response{Status: 200, Body: `{"countryCode":"JP"}`}); r.Status != core.StatusUnlocked {
		t.Fatalf("abema countryCode JP: %+v", r)
	}
	if r := EvalAbema(&core.Response{Status: 200, Body: `{"isAllowed":true}`}); r.Status != core.StatusUnlocked || r.Region != "JP" {
		t.Fatalf("abema isAllowed: %+v", r)
	}
	if r := EvalAbema(&core.Response{Status: 200, Body: `{}`}); r.Status != core.StatusPartial {
		t.Fatalf("abema bare 200 must be PARTIAL not REGION: %+v", r)
	}
	if r := EvalAbema(&core.Response{Status: 200, Body: `{"isoCountryCode":"US"}`}); r.Status != core.StatusRegionBlock {
		t.Fatalf("abema US must be REGION: %+v", r)
	}
	// DMM whitespace variant + JP country wins.
	if r := EvalDMM(&core.Response{Status: 200, Body: `{"data":{"client":{"isForeignAccess": false}}}`}); r.Status != core.StatusUnlocked {
		t.Fatalf("dmm spaced false: %+v", r)
	}
	if r := EvalDMM(&core.Response{Status: 200, Body: `{"data":{"client":{"isForeignAccess":true,"country":"JP"}}}`}); r.Status != core.StatusUnlocked {
		t.Fatalf("dmm JP country wins: %+v", r)
	}
	if r := EvalDMM(&core.Response{Status: 200, Body: `{"data":{}}`}); r.Status != core.StatusError {
		t.Fatalf("dmm no verdict must be ERROR: %+v", r)
	}
	// Spotify launched flag wins over status contradiction.
	if r := EvalSpotify(&core.Response{Status: 200, Body: `{"status":320,"country":"JP","is_country_launched":true}`}); r.Status != core.StatusUnlocked || r.Region != "JP" {
		t.Fatalf("spotify launched JP: %+v", r)
	}
	if r := EvalSpotify(&core.Response{Status: 200, Body: `{"status":320,"country":"CN","is_country_launched":false}`}); r.Status != core.StatusRegionBlock {
		t.Fatalf("spotify not launched: %+v", r)
	}
	// TikTok generic bundle string ignored when region extracted.
	if r := EvalTikTok(&core.Response{Status: 200, Body: `{"region":"JP","x":"currently unavailable"}`}); r.Status != core.StatusUnlocked || r.Region != "JP" {
		t.Fatalf("tiktok JP: %+v", r)
	}
	if r := EvalTikTok(&core.Response{Status: 200, Body: `not available in your country`}); r.Status != core.StatusRegionBlock {
		t.Fatalf("tiktok explicit block: %+v", r)
	}
	// YouTube Premium: INNERTUBE GL wins over generic countryCode; NoPrem template ignored with GL.
	yt := EvalYouTubePremium(&core.Response{Status: 200, Body: `{"countryCode":"US","INNERTUBE_CONTEXT_GL":"JP","x":"Premium is not available in your country"}`})
	if yt.Status != core.StatusUnlocked || yt.Region != "JP" {
		t.Fatalf("yt premium JP GL: %+v", yt)
	}
}
