package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

var (
	reGPTRegion    = regexp.MustCompile(`(?i)unsupported_country|not available in your country|OpenAI's services are not available`)
	reGPTVPN       = regexp.MustCompile(`(?i)vpn|disallowed|Request is not allowed`)
	reGPTAPIKey    = regexp.MustCompile(`(?i)invalid_api_key|missing_authorization|You didn't provide an API key`)
	reClaudeRegion = regexp.MustCompile(`(?i)app-unavailable-in-region|unavailable in your region|not available in your country`)
	reClaudeAuth   = regexp.MustCompile(`(?i)authentication_error|x-api-key`)
	reGeminiA3     = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)
	reGeminiA2     = regexp.MustCompile(`"(?:countryCode|GL)":"([A-Z]{2})"`)
	reGeminiBlock  = regexp.MustCompile(`(?i)Gemini isn't currently supported in your country|not available in your country`)
	reGeminiAPIKey = regexp.MustCompile(`(?i)API_KEY_INVALID|API key not valid|unregistered callers`)
)

// EvalChatGPT classifies OpenAI across trace, Web, iOS app, and API signals.
func EvalChatGPT(traceResp, webResp, iosResp, apiResp *core.Response) core.Result {
	var loc string
	var ev []string
	if traceResp != nil {
		tr := core.ParseTrace(traceResp.Body)
		loc = core.NormalizeRegion(tr["loc"])
		if loc != "" {
			extra := ""
			if w := tr["warp"]; w != "" && w != "off" {
				extra = "(warp=" + w + ")"
			}
			ev = append(ev, "trace="+loc+extra)
		}
	}

	webState, iosState, apiState := "err", "err", "err"
	if webResp != nil {
		if cf := core.DetectCloudflareChallenge(webResp); cf != "" {
			if strings.Contains(cf, "WAF") {
				webState = "blocked"
			} else {
				webState = "challenge"
			}
			ev = append(ev, "web="+cf)
		} else if reGPTRegion.MatchString(webResp.Body) {
			webState = "region"
			ev = append(ev, "web=region_block")
		} else if webResp.Status == 403 && reGPTVPN.MatchString(webResp.Body) {
			webState = "blocked"
			ev = append(ev, "web=vpn_block")
		} else if webResp.Status >= 200 && webResp.Status < 400 {
			if core.OpenAIUnsupported[loc] {
				webState = "region"
			} else {
				webState = "ok"
			}
			ev = append(ev, fmt.Sprintf("web=%d", webResp.Status))
		} else if webResp.Status == 429 {
			webState = "challenge"
			ev = append(ev, "web=429")
		} else if webResp.Status == 403 {
			webState = "blocked"
			ev = append(ev, "web=403")
		}
	}

	if iosResp != nil {
		if cf := core.DetectCloudflareChallenge(iosResp); cf != "" {
			iosState = "challenge"
			ev = append(ev, "ios="+cf)
		} else if reGPTRegion.MatchString(iosResp.Body) || strings.Contains(strings.ToLower(iosResp.Body), "not available") {
			iosState = "region"
			ev = append(ev, "ios=region_block")
		} else if reGPTVPN.MatchString(iosResp.Body) || iosResp.Status == 403 {
			iosState = "blocked"
			ev = append(ev, fmt.Sprintf("ios=vpn_block(%d)", iosResp.Status))
		} else if iosResp.Status >= 200 && iosResp.Status < 300 {
			iosState = "ok"
			ev = append(ev, fmt.Sprintf("ios=%d", iosResp.Status))
		}
	}

	if apiResp != nil {
		if strings.Contains(strings.ToLower(apiResp.Body), "unsupported_country_code") {
			apiState = "region"
			ev = append(ev, "api=region_block")
		} else if apiResp.Status == 401 || reGPTAPIKey.MatchString(apiResp.Body) {
			apiState = "ok"
			ev = append(ev, "api=401_reachable")
		} else if apiResp.Status == 403 {
			apiState = "blocked"
			ev = append(ev, "api=403")
		} else if apiResp.Status >= 200 && apiResp.Status < 300 {
			apiState = "ok"
			ev = append(ev, fmt.Sprintf("api=%d", apiResp.Status))
		}
	}

	var ok []string
	if webState == "ok" {
		ok = append(ok, "Web")
	}
	if iosState == "ok" {
		ok = append(ok, "App")
	}
	if apiState == "ok" {
		ok = append(ok, "API")
	}

	res := core.Result{ID: "chatgpt", Group: "ai", Name: "ChatGPT (Web+App+API)", Region: loc, Evidence: strings.Join(ev, "; ")}
	switch {
	case len(ok) == 3:
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceHigh, "Web + App + API"
	case len(ok) > 0:
		var bad []string
		if webState != "ok" && webState != "err" {
			bad = append(bad, "Web:"+webState)
		}
		if iosState != "ok" && iosState != "err" {
			bad = append(bad, "App:"+iosState)
		}
		if apiState != "ok" && apiState != "err" {
			bad = append(bad, "API:"+apiState)
		}
		extra := ""
		if len(bad) > 0 {
			extra = " (" + strings.Join(bad, ", ") + ")"
		}
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, strings.Join(ok, "+")+" only"+extra
	case webState == "region" || iosState == "region" || apiState == "region" || core.OpenAIUnsupported[loc]:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region"
	case webState == "challenge" || iosState == "challenge":
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceHigh, "CF challenge / Turnstile"
	case webState == "blocked" || iosState == "blocked" || apiState == "blocked":
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceMedium, "VPN / IP blocked"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
	}
	return res
}

// EvalClaude classifies Anthropic across trace, login page (CF/WAF), and Messages API.
func EvalClaude(traceResp, webResp, apiResp *core.Response) core.Result {
	var loc string
	var ev []string
	if traceResp != nil {
		loc = core.NormalizeRegion(core.ParseTrace(traceResp.Body)["loc"])
		if loc != "" {
			ev = append(ev, "trace="+loc)
		}
	}

	webState, apiState := "err", "err"
	if webResp != nil {
		full := webResp.FinalURL + "\n" + webResp.Body
		if reClaudeRegion.MatchString(full) {
			webState = "region"
			ev = append(ev, "web=app_unavailable")
		} else if cf := core.DetectCloudflareChallenge(webResp); cf != "" {
			if strings.Contains(cf, "WAF") {
				webState = "blocked"
			} else {
				webState = "challenge"
			}
			ev = append(ev, "web="+cf)
		} else if webResp.Status == 403 {
			webState = "blocked"
			ev = append(ev, "web=403")
		} else if webResp.Status >= 200 && webResp.Status < 400 {
			if core.ClaudeUnsupported[loc] {
				webState = "region"
			} else {
				webState = "ok"
			}
			ev = append(ev, fmt.Sprintf("web=%d", webResp.Status))
		}
	}
	if apiResp != nil {
		bl := strings.ToLower(apiResp.Body)
		if apiResp.Status == 403 && (strings.Contains(bl, "region") || strings.Contains(bl, "not available") || strings.Contains(bl, "country")) {
			apiState = "region"
			ev = append(ev, "api=region_block")
		} else if apiResp.Status == 401 || reClaudeAuth.MatchString(apiResp.Body) {
			if core.ClaudeUnsupported[loc] {
				apiState = "region"
			} else {
				apiState = "ok"
			}
			ev = append(ev, "api=401_reachable")
		} else if apiResp.Status == 403 {
			apiState = "blocked"
			ev = append(ev, "api=403")
		}
	}

	res := core.Result{ID: "claude", Group: "ai", Name: "Claude (Web+API)", Region: loc, Evidence: strings.Join(ev, "; ")}
	switch {
	case webState == "ok" && apiState == "ok":
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceHigh, "Web + API"
	case webState == "ok":
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, fmt.Sprintf("Web only (API:%s)", apiState)
	case apiState == "ok":
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, fmt.Sprintf("API only (Web:%s)", webState)
	case webState == "region" || apiState == "region" || core.ClaudeUnsupported[loc]:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region"
	case webState == "challenge":
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceHigh, "CF challenge / Turnstile"
	case webState == "blocked" || apiState == "blocked":
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceHigh, "Anthropic WAF / 403"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
	}
	return res
}

// EvalGemini classifies Google Gemini. The generativelanguage API location
// verdict outranks the web page: a 200 web page with an extracted region code
// false-positives on IPs Google geo-shifts (RN direct showed UNLOCK[US] while
// Gemini was actually unavailable). API_KEY_INVALID = location allowed;
// "user location is not supported" = geo-blocked.
func EvalGemini(webResp, apiResp *core.Response) core.Result {
	res := core.Result{ID: "gemini", Group: "ai", Name: "Google Gemini"}

	apiState := "err"
	if apiResp != nil {
		if strings.Contains(strings.ToLower(apiResp.Body), "user location is not supported") {
			apiState = "region"
		} else if (apiResp.Status == 400 || apiResp.Status == 403) && reGeminiAPIKey.MatchString(apiResp.Body) {
			apiState = "ok"
		}
	}

	if webResp == nil {
		switch apiState {
		case "ok":
			res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceMedium, "API location allowed (web failed)", "api=location_ok; web=err"
		case "region":
			res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "API geo-blocked", "api=location_unsupported; web=err"
		default:
			res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Network error (web+API failed)", "web=err; api=err"
		}
		return res
	}

	var region string
	if m := reGeminiA3.FindStringSubmatch(webResp.Body); len(m) > 1 {
		region = core.NormalizeRegion(m[1])
	} else if m := reGeminiA2.FindStringSubmatch(webResp.Body); len(m) > 1 {
		region = core.NormalizeRegion(m[1])
	}
	res.Region = region
	ev := []string{fmt.Sprintf("web=%d", webResp.Status)}
	if region != "" {
		ev = append(ev, "reg="+region)
	}
	ev = append(ev, "api="+apiState)
	res.Evidence = strings.Join(ev, "; ")

	fu := strings.ToLower(webResp.FinalURL)
	webOK := webResp.Status >= 200 && webResp.Status < 400
	switch {
	case apiState == "region":
		// API verdict wins over web 200 + region regex (RN false-positive fix).
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "API geo-blocked (web reachable)"
	case strings.Contains(fu, "google.com.hk") || reGeminiBlock.MatchString(webResp.Body) || core.GeminiUnsupported[region]:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region"
		if strings.Contains(fu, "google.com.hk") {
			res.Region = "HK"
		}
	case strings.Contains(fu, "sorry/index") || strings.Contains(fu, "unusual traffic"):
		if apiState == "ok" {
			res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, "API only (web captcha)"
		} else {
			res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceHigh, "Google captcha"
		}
	case webOK && apiState == "ok":
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceHigh, "Web + API"
	case webOK:
		// Web alone never proves unlock; API unverified (network/schema).
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceMedium, "Web only (API unverified)"
	case apiState == "ok":
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, "API only (web blocked)"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("Network/HTTP error (web=%d)", webResp.Status)
	}
	return res
}

// EvalCopilot evaluates Microsoft Copilot's /c/api/user endpoint.
func EvalCopilot(resp *core.Response) core.Result {
	res := core.Result{ID: "copilot", Group: "ai", Name: "Microsoft Copilot"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
		return res
	}
	if resp.Status == 302 && resp.Headers.Get("Location") == "/" {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceHigh, "Redirected to / (blocked)", "http=302; loc=/"
		return res
	}
	if resp.Status == 403 {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported (403)", "http=403"
		return res
	}
	if resp.Status == 200 {
		var body struct {
			RegionCode string `json:"regionCode"`
		}
		if err := json.Unmarshal([]byte(resp.Body), &body); err == nil {
			if reg := core.NormalizeRegion(body.RegionCode); reg != "" {
				res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, reg, core.ConfidenceHigh, "API unlocked", "regionCode="+reg
				return res
			}
		}
	}
	res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
	return res
}

func makeCFTraceProbe(id, group, sub, name, targetURL string, restricted map[string]bool, blockRe *regexp.Regexp, blockStatus core.Status, blockDetail string, quick, reachableOnly bool) core.Probe {
	return core.Probe{
		ID: id, Group: group, SubGroup: sub, Name: name, Quick: quick,
		Run: func(ctx context.Context, client *core.Client) core.Result {
			start := time.Now()
			u, _ := url.Parse(targetURL)
			traceURL := u.Scheme + "://" + u.Host + "/cdn-cgi/trace"

			var (
				wg    sync.WaitGroup
				tResp *core.Response
				wResp *core.Response
				wErr  error
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				tResp, _ = client.Do(ctx, traceURL, core.RequestOptions{Timeout: 4500 * time.Millisecond})
			}()
			go func() {
				defer wg.Done()
				wResp, wErr = client.Get(ctx, targetURL)
			}()
			wg.Wait()

			var loc string
			if tResp != nil {
				loc = core.NormalizeRegion(core.ParseTrace(tResp.Body)["loc"])
			}
			lat := time.Since(start).Milliseconds()
			res := core.Result{ID: id, Group: group, SubGroup: sub, Name: name, Region: loc, LatencyMs: lat}
			if wErr != nil || wResp == nil {
				res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Request failed"
				res.Evidence = "method=homepage/cf-trace; err"
				return res
			}
			res.IPVersion = wResp.IPVersion
			if reachableOnly {
				res.Evidence = fmt.Sprintf("method=homepage/cf-trace; trace=%s; http=%d", nonEmpty(loc, "?"), wResp.Status)
			} else {
				res.Evidence = fmt.Sprintf("trace=%s; http=%d", nonEmpty(loc, "?"), wResp.Status)
			}
			full := wResp.FinalURL + "\n" + wResp.Body

			if blockRe != nil && blockRe.MatchString(full) {
				st := blockStatus
				if st == "" {
					st = core.StatusRegionBlock
				}
				res.Status, res.Confidence, res.Detail = st, core.ConfidenceHigh, blockDetail
				return res
			}
			if loc != "" && restricted[loc] {
				res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Restricted ("+loc+")"
				return res
			}
			if cf := core.DetectCloudflareChallenge(wResp); cf != "" {
				if strings.Contains(cf, "WAF") {
					res.Status = core.StatusIPBlocked
				} else {
					res.Status = core.StatusChallenge
				}
				res.Confidence, res.Detail = core.ConfidenceHigh, cf
				return res
			}
			if wResp.Status == 403 || wResp.Status == 451 {
				res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceHigh, fmt.Sprintf("Blocked (%d)", wResp.Status)
				return res
			}
			if wResp.Status == 429 {
				res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceMedium, "Rate limited (429)"
				return res
			}
			if wResp.Status >= 200 && wResp.Status < 400 {
				if reachableOnly {
					res.Status, res.Confidence, res.Detail = core.StatusReachable, core.ConfidenceLow, "Reachable (playback unverified)"
					return res
				}
				conf := core.ConfidenceMedium
				if loc != "" {
					conf = core.ConfidenceHigh
				}
				res.Status, res.Confidence, res.Detail = core.StatusUnlocked, conf, "Accessible"
				return res
			}
			res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", wResp.Status)
			return res
		},
	}
}

func aiProbes() []core.Probe {
	return []core.Probe{
		{
			ID: "chatgpt", Group: "ai", Name: "ChatGPT (Web+App+API)", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				var wg sync.WaitGroup
				var tR, wR, iR, aR *core.Response
				wg.Add(4)
				go func() {
					defer wg.Done()
					tR, _ = client.Do(ctx, "https://chatgpt.com/cdn-cgi/trace", core.RequestOptions{Timeout: 5 * time.Second})
				}()
				go func() { defer wg.Done(); wR, _ = client.Get(ctx, "https://chatgpt.com/") }()
				go func() {
					defer wg.Done()
					iR, _ = client.Get(ctx, "https://ios.chat.openai.com/public-api/mobile/server_status/v1", map[string]string{
						"User-Agent": core.DefaultIOSUA, "Accept": "application/json",
					})
				}()
				go func() {
					defer wg.Done()
					aR, _ = client.Get(ctx, "https://api.openai.com/v1/models", map[string]string{"Accept": "application/json"})
				}()
				wg.Wait()
				r := EvalChatGPT(tR, wR, iR, aR)
				if wR != nil {
					r.IPVersion = wR.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		makeCFTraceProbe("sora", "ai", "", "OpenAI Sora", "https://sora.chatgpt.com/", core.OpenAIUnsupported, regexp.MustCompile(`(?i)not available in your country|unsupported_country`), core.StatusRegionBlock, "Unsupported region", false, true),
		{
			ID: "claude", Group: "ai", Name: "Claude (Web+API)", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				var wg sync.WaitGroup
				var tR, wR, aR *core.Response
				wg.Add(3)
				go func() {
					defer wg.Done()
					tR, _ = client.Do(ctx, "https://claude.ai/cdn-cgi/trace", core.RequestOptions{Timeout: 5 * time.Second})
				}()
				go func() { defer wg.Done(); wR, _ = client.Get(ctx, "https://claude.ai/login") }()
				go func() {
					defer wg.Done()
					aR, _ = client.Post(ctx, "https://api.anthropic.com/v1/messages", "application/json", "{}", map[string]string{"anthropic-version": "2023-06-01"})
				}()
				wg.Wait()
				r := EvalClaude(tR, wR, aR)
				if wR != nil {
					r.IPVersion = wR.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "gemini", Group: "ai", Name: "Google Gemini", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				var wg sync.WaitGroup
				var wR, aR *core.Response
				apiURL := "https://generativelanguage.googleapis.com/v1beta/models?key=veloxunlock-invalid-key"
				wg.Add(2)
				go func() { defer wg.Done(); wR, _ = client.Get(ctx, "https://gemini.google.com/?hl=en") }()
				go func() {
					defer wg.Done()
					aR, _ = client.Get(ctx, apiURL, map[string]string{"Accept": "application/json"})
				}()
				wg.Wait()
				// One retry per side on network failure before reporting ERROR.
				if wR == nil && ctx.Err() == nil {
					wR, _ = client.Get(ctx, "https://gemini.google.com/?hl=en")
				}
				if aR == nil && ctx.Err() == nil {
					aR, _ = client.Get(ctx, apiURL, map[string]string{"Accept": "application/json"})
				}
				r := EvalGemini(wR, aR)
				if wR != nil {
					r.IPVersion = wR.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "copilot", Group: "ai", Name: "Microsoft Copilot", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, _ := client.Do(ctx, "https://copilot.microsoft.com/c/api/user?api-version=2", core.RequestOptions{
					FollowRedirects: core.BoolPtr(false),
					Headers:         map[string]string{"Accept": "application/json"},
				})
				r := EvalCopilot(resp)
				if resp != nil {
					r.IPVersion = resp.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		// Basic homepage/CF-trace probes: strictly REACHABLE (playback/entitlement unverified), confidence=low, excluded from totals & scores.
		makeCFTraceProbe("grok", "ai", "", "Grok (xAI)", "https://grok.com/", core.SanctionsRestricted, nil, "", "", true, true),
		makeCFTraceProbe("perplexity", "ai", "", "Perplexity", "https://www.perplexity.ai/", core.SanctionsRestricted, nil, "", "", true, true),
		makeCFTraceProbe("mistral", "ai", "", "Mistral AI", "https://chat.mistral.ai/", nil, nil, "", "", false, true),
		makeCFTraceProbe("poe", "ai", "", "Poe", "https://poe.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("aistudio", "ai", "", "Google AI Studio", "https://aistudio.google.com/", nil, regexp.MustCompile(`(?i)available-regions|not available in your country`), core.StatusRegionBlock, "Unsupported region", false, true),
		makeCFTraceProbe("notebooklm", "ai", "", "Google NotebookLM", "https://notebooklm.google.com/", nil, regexp.MustCompile(`(?i)not available in your country|supported countries`), core.StatusRegionBlock, "Unsupported region", false, true),
		makeCFTraceProbe("metaai", "ai", "", "Meta AI", "https://www.meta.ai/", nil, regexp.MustCompile(`(?i)not available in your country|Meta AI isn't available yet`), core.StatusRegionBlock, "Unsupported region", false, true),
		makeCFTraceProbe("deepseek", "ai", "", "DeepSeek", "https://chat.deepseek.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("kimi", "ai", "", "Kimi (Moonshot)", "https://kimi.moonshot.cn/", nil, nil, "", "", false, true),
		makeCFTraceProbe("coze", "ai", "", "Coze", "https://www.coze.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("huggingface", "ai", "", "HuggingFace", "https://huggingface.co/", nil, nil, "", "", false, true),
	}
}
