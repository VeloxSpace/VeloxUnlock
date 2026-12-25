package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

var (
	reAbemaISO     = regexp.MustCompile(`"(?:isoCountryCode|countryCode|country|region)"\s*:\s*"([A-Za-z]{2,3})"`)
	reAbemaAllowed = regexp.MustCompile(`"(?:isAllowed|allowed)"\s*:\s*(true|false)`)
)

// EvalAbema accepts every field spelling the ip/check API has used, at any
// nesting depth; a 200 with no explicit foreign verdict is PARTIAL, never a
// false REGION_BLOCK, and a bare 403/429 is a block/challenge, not REGION.
func EvalAbema(resp *core.Response) core.Result {
	res := core.Result{ID: "abema", Group: "asia", SubGroup: "jp", Name: "AbemaTV (JP)"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Network error (request failed)"
		return res
	}
	var p struct {
		ISOCountryCode string `json:"isoCountryCode"`
		CountryCode    string `json:"countryCode"`
		Country        string `json:"country"`
		Region         string `json:"region"`
		IsAllowed      *bool  `json:"isAllowed"`
		Allowed        *bool  `json:"allowed"`
	}
	_ = json.Unmarshal([]byte(resp.Body), &p)
	iso := ""
	for _, c := range []string{p.ISOCountryCode, p.CountryCode, p.Country, p.Region} {
		if iso = core.NormalizeRegion(c); iso != "" {
			break
		}
	}
	if iso == "" {
		if m := reAbemaISO.FindStringSubmatch(resp.Body); len(m) > 1 {
			iso = core.NormalizeRegion(m[1])
		}
	}
	res.Region, res.Evidence = iso, fmt.Sprintf("http=%d; iso=%s", resp.Status, nonEmpty(iso, "?"))
	allowed := p.IsAllowed
	if allowed == nil {
		allowed = p.Allowed
	}
	if allowed == nil {
		if m := reAbemaAllowed.FindStringSubmatch(resp.Body); len(m) > 1 {
			v := m[1] == "true"
			allowed = &v
		}
	}
	switch {
	case allowed != nil && *allowed && resp.Status == 200:
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusUnlocked, "JP", core.ConfidenceHigh, "JP unlocked"
	case allowed != nil && !*allowed:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "JP only (not allowed)"
	case resp.Status == 403 || resp.Status == 451:
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceMedium, fmt.Sprintf("IP check blocked (%d)", resp.Status)
	case resp.Status == 429:
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceMedium, "Rate limited (429)"
	case resp.Status == 200 && iso == "JP":
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceHigh, "JP unlocked"
	case resp.Status == 200 && iso != "":
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "JP only ("+iso+")"
	case resp.Status == 200:
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceLow, "IP check OK (region unverified)"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
	}
	return res
}

var (
	reDMMForeign = regexp.MustCompile(`"isForeignAccess"\s*:\s*(true|false)`)
	reDMMCountry = regexp.MustCompile(`"country"\s*:\s*"([A-Za-z]{2,3})"`)
)

// EvalDMM tolerates GraphQL whitespace variants; an explicit JP country wins
// over a stale foreign flag, and a 200 without either field is ERROR.
func EvalDMM(resp *core.Response) core.Result {
	res := core.Result{ID: "dmm", Group: "asia", SubGroup: "jp", Name: "DMM TV (JP)"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Network error (request failed)"
		return res
	}
	country := ""
	if m := reDMMCountry.FindStringSubmatch(resp.Body); len(m) > 1 {
		country = core.NormalizeRegion(m[1])
	}
	foreign := ""
	if m := reDMMForeign.FindStringSubmatch(resp.Body); len(m) > 1 {
		foreign = m[1]
	}
	res.Evidence = fmt.Sprintf("http=%d; foreign=%s; country=%s", resp.Status, nonEmpty(foreign, "?"), nonEmpty(country, "?"))
	switch {
	case country == "JP" || foreign == "false":
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusUnlocked, "JP", core.ConfidenceHigh, "GraphQL JP unlocked"
	case foreign == "true" || (country != "" && country != "JP"):
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusRegionBlock, country, core.ConfidenceHigh, "Foreign access blocked"
	case resp.Status == 403 || resp.Status == 451:
		// No verdict field: a WAF/geo 403 is a block, not proof of region.
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceMedium, fmt.Sprintf("GraphQL blocked (%d, no verdict)", resp.Status)
	case resp.Status == 429:
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceMedium, "Rate limited (429)"
	case strings.Contains(resp.Body, `"errors"`):
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("GraphQL error (HTTP %d, no verdict)", resp.Status)
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d (no verdict field)", resp.Status)
	}
	return res
}

// EvalMyTVSuper keeps homepage semantics strictly REACHABLE/low: a 200
// homepage never proves HK playback entitlement. Only an explicit geo
// notice is REGION; 403/429 are block/challenge; anything else that did
// not produce a homepage is ERROR (network/HTTP), never REGION.
func EvalMyTVSuper(resp *core.Response, traceLoc string) core.Result {
	res := core.Result{ID: "mytvsuper", Group: "asia", SubGroup: "hk", Name: "myTV SUPER (HK)", Region: core.NormalizeRegion(traceLoc)}
	if resp == nil {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Network error (request failed)", "method=homepage/cf-trace; err"
		return res
	}
	res.Evidence = fmt.Sprintf("method=homepage/cf-trace; trace=%s; http=%d", nonEmpty(res.Region, "?"), resp.Status)
	bl := strings.ToLower(resp.Body)
	geoNotice := strings.Contains(bl, "not available in your region") ||
		strings.Contains(bl, "not available in your country") ||
		strings.Contains(bl, "only available in hong kong") ||
		strings.Contains(resp.Body, "只限香港") ||
		strings.Contains(resp.Body, "不在服務地區")
	switch {
	case geoNotice:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "HK/MO only (geo notice)"
	case resp.Status == 403 || resp.Status == 451:
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceMedium, fmt.Sprintf("Blocked (%d)", resp.Status)
	case resp.Status == 429:
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceMedium, "Rate limited (429)"
	case resp.Status >= 200 && resp.Status < 400:
		res.Status, res.Confidence, res.Detail = core.StatusReachable, core.ConfidenceLow, "Reachable (playback unverified)"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
	}
	return res
}

func apacProbes() []core.Probe {
	return []core.Probe{
		{
			ID: "bilibili-zone", Group: "asia", SubGroup: "hk", Name: "Bilibili (Zone-Aware)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				res := core.Result{ID: "bilibili-zone", Group: "asia", SubGroup: "hk", Name: "Bilibili (Zone-Aware)"}
				zR, err := client.Get(ctx, "https://api.bilibili.com/x/web-interface/zone", map[string]string{"Accept": "application/json"})
				res.LatencyMs = time.Since(start).Milliseconds()
				if err != nil || zR == nil {
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
					return res
				}
				var zd struct {
					Data struct {
						CountryCode int `json:"country_code"`
					} `json:"data"`
				}
				_ = json.Unmarshal([]byte(zR.Body), &zd)
				reg := core.CallingToAlpha2[zd.Data.CountryCode]
				res.Region = reg
				var testURL string
				switch reg {
				case "HK", "MO":
					testURL = "https://api.bilibili.com/pgc/player/web/playurl?avid=473502608&cid=845838026&qn=0&type=&otype=json&ep_id=678506&fourk=1&fnver=0&fnval=16&module=bangumi"
				case "TW":
					testURL = "https://api.bilibili.com/pgc/player/web/playurl?avid=50762638&cid=100279344&qn=0&type=&otype=json&ep_id=268176&fourk=1&fnver=0&fnval=16&module=bangumi"
				case "TH":
					testURL = "https://api.bilibili.tv/intl/gateway/web/playurl?s_locale=en_US&platform=web&ep_id=10077726"
				case "ID":
					testURL = "https://api.bilibili.tv/intl/gateway/web/playurl?s_locale=en_US&platform=web&ep_id=11130043"
				case "VN":
					testURL = "https://api.bilibili.tv/intl/gateway/web/playurl?s_locale=en_US&platform=web&ep_id=11405745"
				case "MY", "SG", "PH":
					testURL = "https://api.bilibili.tv/intl/gateway/web/playurl?s_locale=en_US&platform=web&ep_id=347666"
				default:
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Outside HK/MO/TW/SEA", fmt.Sprintf("zone_cc=%d", zd.Data.CountryCode)
					return res
				}
				pR, err := client.Get(ctx, testURL, map[string]string{"Accept": "application/json"})
				res.LatencyMs = time.Since(start).Milliseconds()
				if err != nil || pR == nil {
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "PlayURL failed"
					return res
				}
				var pd struct {
					Code int `json:"code"`
				}
				_ = json.Unmarshal([]byte(pR.Body), &pd)
				if pd.Code == 0 {
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceHigh, reg+" anime unlocked", "code=0"
				} else {
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusPartial, core.ConfidenceHigh, fmt.Sprintf("Restricted (%d)", pd.Code), fmt.Sprintf("code=%d", pd.Code)
				}
				return res
			},
		},
		{
			ID: "bahamut", Group: "asia", SubGroup: "tw", Name: "Bahamut Anime (TW)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				res := core.Result{ID: "bahamut", Group: "asia", SubGroup: "tw", Name: "Bahamut Anime (TW)"}
				r1, err := client.Get(ctx, "https://ani.gamer.com.tw/ajax/getdeviceid.php", map[string]string{"Accept": "application/json"})
				res.LatencyMs = time.Since(start).Milliseconds()
				if err != nil || r1 == nil || r1.Body == "" || strings.HasPrefix(r1.Body, "<") {
					res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Blocked / challenge"
					return res
				}
				var d1 struct {
					DeviceID string `json:"deviceid"`
				}
				_ = json.Unmarshal([]byte(r1.Body), &d1)
				if d1.DeviceID == "" {
					res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "No deviceid"
					return res
				}
				r2, _ := client.Get(ctx, "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=37783&device="+d1.DeviceID, map[string]string{"Accept": "application/json"})
				var d2 struct {
					AnimeSn int `json:"animeSn"`
				}
				if r2 != nil {
					_ = json.Unmarshal([]byte(r2.Body), &d2)
				}
				if d2.AnimeSn == 0 {
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Unauthorized (non-TW)", "sn2=0"
					return res
				}
				r3, _ := client.Get(ctx, "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=38832&device="+d1.DeviceID, map[string]string{"Accept": "application/json"})
				var d3 struct {
					AnimeSn int `json:"animeSn"`
				}
				if r3 != nil {
					_ = json.Unmarshal([]byte(r3.Body), &d3)
				}
				res.LatencyMs = time.Since(start).Milliseconds()
				res.Evidence = fmt.Sprintf("sn2=%d; sn3=%d", d2.AnimeSn, d3.AnimeSn)
				if d3.AnimeSn != 0 {
					res.Status, res.Region, res.Confidence, res.Detail = core.StatusUnlocked, "TW", core.ConfidenceHigh, "TW full unlock"
				} else {
					res.Status, res.Region, res.Confidence, res.Detail = core.StatusPartial, "HK", core.ConfidenceHigh, "Partial (non-TW)"
				}
				return res
			},
		},
		{
			ID: "abema", Group: "asia", SubGroup: "jp", Name: "AbemaTV (JP)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				hdr := map[string]string{
					"Accept":          "application/json",
					"Accept-Language": "ja-JP,ja;q=0.9",
					"Origin":          "https://abema.tv",
					"Referer":         "https://abema.tv/",
				}
				resp, _ := client.Get(ctx, "https://api.abema.io/v1/ip/check?device=android", hdr)
				if resp == nil && ctx.Err() == nil {
					resp, _ = client.Get(ctx, "https://api.abema.io/v1/ip/check?device=android", hdr)
				}
				r := EvalAbema(resp)
				if resp != nil {
					r.IPVersion = resp.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "tver", Group: "asia", SubGroup: "jp", Name: "TVer (JP)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://playback.api.streaks.jp/v1/projects/tver-simul-ntv/medias/ref:simul-ntv", map[string]string{"x-streaks-api-key": "ntv"})
				lat := time.Since(start).Milliseconds()
				if err != nil || resp == nil {
					return core.Result{ID: "tver", Group: "asia", SubGroup: "jp", Name: "TVer (JP)", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: "Probe failed", LatencyMs: lat}
				}
				if resp.Status == 200 {
					return core.Result{ID: "tver", Group: "asia", SubGroup: "jp", Name: "TVer (JP)", Status: core.StatusUnlocked, Region: "JP", Confidence: core.ConfidenceHigh, Detail: "Streaks API unlocked", Evidence: "http=200", LatencyMs: lat}
				}
				if resp.Status == 403 {
					return core.Result{ID: "tver", Group: "asia", SubGroup: "jp", Name: "TVer (JP)", Status: core.StatusRegionBlock, Confidence: core.ConfidenceHigh, Detail: "JP only (403)", Evidence: "http=403", LatencyMs: lat}
				}
				return core.Result{ID: "tver", Group: "asia", SubGroup: "jp", Name: "TVer (JP)", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: fmt.Sprintf("HTTP %d", resp.Status), LatencyMs: lat}
			},
		},
		{
			ID: "dmm", Group: "asia", SubGroup: "jp", Name: "DMM TV (JP)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				// The GraphQL gateway rejects bare cross-origin posts;
				// send the web player's Origin/Referer like a browser.
				hdr := map[string]string{
					"Accept":          "application/json",
					"Accept-Language": "ja-JP,ja;q=0.9",
					"Origin":          "https://tv.dmm.com",
					"Referer":         "https://tv.dmm.com/",
				}
				body := `{"query":"query FetchClient { client { isForeignAccess country } }"}`
				resp, _ := client.Post(ctx, "https://api.tv.dmm.com/graphql", "application/json", body, hdr)
				if resp == nil && ctx.Err() == nil {
					resp, _ = client.Post(ctx, "https://api.tv.dmm.com/graphql", "application/json", body, hdr)
				}
				r := EvalDMM(resp)
				if r.Status == core.StatusError && ctx.Err() == nil {
					// GraphQL gateway often answers without a verdict
					// field. Fall back to the storefront: foreign exits
					// get the region notice, JP exits get the catalog.
					if web, err := client.Get(ctx, "https://tv.dmm.com/", hdr); err == nil && web != nil {
						if strings.Contains(web.Body, "お住まいの地域") || strings.Contains(web.FinalURL, "not-available") || strings.Contains(strings.ToLower(web.Body), "not available in your region") {
							r.Status, r.Confidence, r.Detail, r.Evidence = core.StatusRegionBlock, core.ConfidenceMedium, "JP only (storefront notice)", fmt.Sprintf("http=%d", web.Status)
						} else if web.Status == 200 && len(web.Body) > 2000 {
							// A 200 storefront page alone does not prove JP
							// playback (foreign exits get it too); stay REACH.
							r.Status, r.Confidence, r.Detail, r.Evidence = core.StatusReachable, core.ConfidenceLow, "Storefront reachable (JP playback unverified)", fmt.Sprintf("http=%d", web.Status)
						}
					}
				}
				if resp != nil {
					r.IPVersion = resp.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "hotstar", Group: "asia", Name: "Hotstar",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Do(ctx, "https://api.hotstar.com/o/v1/page/1557?offset=0&size=20&tao=0&tas=20", core.RequestOptions{FollowRedirects: core.BoolPtr(false)})
				lat := time.Since(start).Milliseconds()
				res := core.Result{ID: "hotstar", Group: "asia", Name: "Hotstar", LatencyMs: lat}
				if err != nil || resp == nil {
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
					return res
				}
				switch resp.Status {
				case 475:
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported (475)", "http=475"
				case 472, 473, 474:
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceHigh, fmt.Sprintf("Blocked (%d)", resp.Status), fmt.Sprintf("http=%d", resp.Status)
				case 401:
					w, _ := client.Do(ctx, "https://www.hotstar.com", core.RequestOptions{FollowRedirects: core.BoolPtr(false)})
					loc := ""
					if w != nil {
						loc = w.Headers.Get("Location")
					}
					parts := strings.SplitN(loc, "/", 4)
					if len(parts) >= 4 {
						if cc := core.NormalizeRegion(parts[3]); cc != "" {
							res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, cc, core.ConfidenceHigh, "API + Web unlocked", "loc="+loc
							return res
						}
					}
					res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceMedium, "Unavailable"
				default:
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
				}
				return res
			},
		},
		// Basic homepage/CF-trace probes: strictly reported as REACHABLE (playback unverified), confidence=low, excluded from scores/totals.
		makeCFTraceProbe("niconico", "asia", "jp", "NicoNico (JP)", "https://www.nicovideo.jp/watch/so40278367", nil, nil, "", "", false, true),
		makeCFTraceProbe("unext", "asia", "jp", "U-NEXT (JP)", "https://video.unext.jp/", nil, nil, "", "", false, true),
		makeCFTraceProbe("lemino", "asia", "jp", "Lemino (JP)", "https://lemino.docomo.ne.jp/", nil, nil, "", "", false, true),
		makeCFTraceProbe("rakutentv", "asia", "jp", "Rakuten TV (JP)", "https://tv.rakuten.co.jp/", nil, nil, "", "", false, true),
		makeCFTraceProbe("fod", "asia", "jp", "FOD (JP)", "https://fod.fujitv.co.jp/", nil, nil, "", "", false, true),
		makeCFTraceProbe("viu", "asia", "hk", "Viu", "https://www.viu.com/", nil, regexp.MustCompile(`(?i)no-service|not available in your`), core.StatusRegionBlock, "No service region", false, true),
		{
			ID: "mytvsuper", Group: "asia", SubGroup: "hk", Name: "myTV SUPER (HK)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				hdr := map[string]string{"Accept-Language": "zh-HK,zh;q=0.9,en;q=0.8"}
				var wg sync.WaitGroup
				var tResp, wResp *core.Response
				wg.Add(2)
				go func() {
					defer wg.Done()
					tResp, _ = client.Do(ctx, "https://www.mytvsuper.com/cdn-cgi/trace", core.RequestOptions{Timeout: 4500 * time.Millisecond})
				}()
				go func() {
					defer wg.Done()
					wResp, _ = client.Get(ctx, "https://www.mytvsuper.com/", hdr)
				}()
				wg.Wait()
				if wResp == nil && ctx.Err() == nil {
					wResp, _ = client.Get(ctx, "https://www.mytvsuper.com/", hdr)
				}
				loc := ""
				if tResp != nil {
					loc = core.ParseTrace(tResp.Body)["loc"]
				}
				r := EvalMyTVSuper(wResp, loc)
				if wResp != nil {
					r.IPVersion = wResp.IPVersion
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		makeCFTraceProbe("tvbanywhere", "asia", "hk", "TVBAnywhere+", "https://www.tvbanywhere.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("kktv", "asia", "tw", "KKTV (TW)", "https://www.kktv.me/", nil, nil, "", "", false, true),
		makeCFTraceProbe("litv", "asia", "tw", "LiTV (TW)", "https://www.litv.tv/", nil, nil, "", "", false, true),
		makeCFTraceProbe("friday", "asia", "tw", "friDay Video (TW)", "https://video.friday.tw/", nil, nil, "", "", false, true),
		makeCFTraceProbe("coupang", "asia", "kr", "Coupang Play (KR)", "https://www.coupangplay.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("mewatch", "asia", "", "meWATCH (SG)", "https://www.mewatch.sg/", nil, nil, "", "", false, true),
		makeCFTraceProbe("iqiyi-intl", "asia", "", "iQIYI Intl", "https://www.iq.com/", nil, nil, "", "", false, true),
	}
}
