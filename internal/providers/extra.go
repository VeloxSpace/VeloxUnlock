package providers

import (
	"context"
	"regexp"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

var (
	rePlayA3    = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)
	rePlayCC    = regexp.MustCompile(`"(?:countryCode|GL)":"([A-Z]{2})"`)
	rePlayBlock = regexp.MustCompile(`(?i)not available in your country|isn't available in your country|Google Play is not available`)
)

// EvalGooglePlay classifies Google Play store region. A 200 homepage alone is
// only REACHABLE/low; UNLOCKED requires an extracted store region that Play
// actually serves (CN excluded; HK/TW/JP/US etc. served).
func EvalGooglePlay(resp *core.Response) core.Result {
	res := core.Result{ID: "google-play", Group: "global", Name: "Google Play"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Network error (request failed)"
		return res
	}
	var region string
	if m := rePlayA3.FindStringSubmatch(resp.Body); len(m) > 1 {
		region = core.NormalizeRegion(m[1])
	} else if m := rePlayCC.FindStringSubmatch(resp.Body); len(m) > 1 {
		region = core.NormalizeRegion(m[1])
	}
	res.Region = region
	switch {
	case rePlayBlock.MatchString(resp.Body) || region == "CN":
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Play unavailable in region", "reg="+nonEmpty(region, "?")
	case resp.Status >= 200 && resp.Status < 400 && region != "":
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceMedium, "Store region verified", "reg="+region
	case resp.Status >= 200 && resp.Status < 400:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusReachable, core.ConfidenceLow, "Reachable (region unverified)", "method=homepage; http=200"
	case resp.Status == 403 || resp.Status == 451:
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceMedium, "Blocked (403/451)"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
	}
	return res
}

func googlePlayProbe() core.Probe {
	return core.Probe{
		ID: "google-play", Group: "global", Name: "Google Play", Quick: true,
		Run: func(ctx context.Context, client *core.Client) core.Result {
			start := time.Now()
			resp, _ := client.Get(ctx, "https://play.google.com/store?hl=en")
			if resp == nil && ctx.Err() == nil {
				resp, _ = client.Get(ctx, "https://play.google.com/store?hl=en") // one retry on network failure
			}
			r := EvalGooglePlay(resp)
			if resp != nil {
				r.IPVersion = resp.IPVersion
			}
			r.LatencyMs = time.Since(start).Milliseconds()
			return r
		},
	}
}

// extraAIProbes: homepage-only checks, strictly REACHABLE/low, excluded from scores.
func extraAIProbes() []core.Probe {
	return []core.Probe{
		makeCFTraceProbe("muse", "ai", "", "Muse", "https://muse.ai/", nil, nil, "", "", true, true),
		makeCFTraceProbe("github-copilot", "ai", "", "GitHub Copilot", "https://github.com/features/copilot", nil, nil, "", "", false, true),
		makeCFTraceProbe("midjourney", "ai", "", "Midjourney", "https://www.midjourney.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("elevenlabs", "ai", "", "ElevenLabs", "https://elevenlabs.io/", nil, nil, "", "", false, true),
		makeCFTraceProbe("suno", "ai", "", "Suno", "https://suno.com/", nil, nil, "", "", false, true),
	}
}

// extraGlobalProbes: Google Play (region-verified) + homepage-only REACHABLE checks.
func extraGlobalProbes() []core.Probe {
	block := regexp.MustCompile(`(?i)not available in your country|not available in your region|unavailable in your region`)
	return []core.Probe{
		googlePlayProbe(),
		makeCFTraceProbe("appletv", "global", "", "Apple TV+", "https://tv.apple.com/", nil, block, core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("espnplus", "global", "", "ESPN+", "https://www.espn.com/espnplus/", nil, block, core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("x", "global", "", "X (Twitter)", "https://x.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("discord", "global", "", "Discord", "https://discord.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("telegram", "global", "", "Telegram", "https://web.telegram.org/", nil, nil, "", "", false, true),
		makeCFTraceProbe("deezer", "global", "", "Deezer", "https://www.deezer.com/", nil, block, core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("tidal", "global", "", "Tidal", "https://tidal.com/", nil, block, core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("epic", "global", "", "Epic Games", "https://store.epicgames.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("xbox", "global", "", "Xbox", "https://www.xbox.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("playstation", "global", "", "PlayStation", "https://www.playstation.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("binance", "global", "", "Binance", "https://www.binance.com/", nil, regexp.MustCompile(`(?i)not available in your|restricted location|service unavailable in your`), core.StatusRegionBlock, "Restricted location", false, true),
		makeCFTraceProbe("coinbase", "global", "", "Coinbase", "https://www.coinbase.com/", nil, regexp.MustCompile(`(?i)not available in your|unsupported country`), core.StatusRegionBlock, "Unsupported country", false, true),
	}
}

// extraAsiaProbes: homepage-only REACHABLE checks.
func extraAsiaProbes() []core.Probe {
	return []core.Probe{
		makeCFTraceProbe("wetv", "asia", "", "WeTV", "https://wetv.vip/", nil, nil, "", "", false, true),
		makeCFTraceProbe("youku", "asia", "", "Youku", "https://www.youku.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("mangotv", "asia", "", "MangoTV", "https://www.mgtv.com/", nil, nil, "", "", false, true),
	}
}
