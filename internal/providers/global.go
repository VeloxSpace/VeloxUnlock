package providers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

var (
	reNFRegionURL  = regexp.MustCompile(`(?i)netflix\.com/([a-z]{2}(?:-[a-z]{2})?)/title/`)
	reNFRegionJSON = regexp.MustCompile(`"requestCountry":\{"id":"([A-Z]{2})"`)
	reNFNotFound   = regexp.MustCompile(`(?i)Oh no!|Not Found|page cannot be found|unavailable in your country`)
	reYTGL         = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`)
	reYTGLAlt      = regexp.MustCompile(`"(?:GL|countryCode)":"([A-Z]{2})"`)
	reYTNoPrem     = regexp.MustCompile(`(?i)Premium is not available in your country|YouTube Premium is not available`)
	reYTCDN        = regexp.MustCompile(`(?i)=>\s*([a-z0-9-]+-[a-z0-9]+)`)
	reTTRegion     = regexp.MustCompile(`(?i)"region":"([A-Z]{2})"`)
	rePrimeTerr    = regexp.MustCompile(`(?i)"currentTerritory":"([A-Z]{2})"`)
	reCrunchyCC    = regexp.MustCompile(`(?i)"country":"([A-Z]{2})"`)
)

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// EvalNetflix applies dual non-original ID verification vs originals-only check.
func EvalNetflix(aResp, bResp, oResp *core.Response) core.Result {
	parseReg := func(r *core.Response) string {
		if r == nil {
			return ""
		}
		if m := reNFRegionURL.FindStringSubmatch(r.FinalURL); len(m) > 1 {
			return core.NormalizeRegion(strings.Split(m[1], "-")[0])
		}
		if m := reNFRegionJSON.FindStringSubmatch(r.Body); len(m) > 1 {
			return core.NormalizeRegion(m[1])
		}
		return ""
	}
	isOK := func(r *core.Response) bool {
		return r != nil && r.Status == 200 && !reNFNotFound.MatchString(r.Body)
	}
	statusOf := func(r *core.Response, ok bool) string {
		if r == nil {
			return "err"
		}
		if ok {
			return fmt.Sprintf("%d(ok)", r.Status)
		}
		return fmt.Sprintf("%d", r.Status)
	}

	aOK, bOK, oOK := isOK(aResp), isOK(bResp), isOK(oResp)
	ev := fmt.Sprintf("70143836=%s; 81280792=%s; 80018499=%s", statusOf(aResp, aOK), statusOf(bResp, bOK), statusOf(oResp, oOK))
	res := core.Result{ID: "netflix", Group: "global", Name: "Netflix", Evidence: ev}

	region := ""
	if aOK {
		region = parseReg(aResp)
	}
	if region == "" && bOK {
		region = parseReg(bResp)
	}
	if region == "" {
		region = parseReg(oResp)
	}
	if region == "" && (aOK || bOK) {
		region = "US"
	}
	res.Region = region

	switch {
	case aOK && bOK:
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceHigh, "Full catalog (dual-ID)"
	case aOK || bOK:
		res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceMedium, "Full catalog (1/2 IDs)"
	case oOK:
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceHigh, "Originals only"
	case (aResp != nil && aResp.Status == 403) || (bResp != nil && bResp.Status == 403):
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusIPBlocked, "", core.ConfidenceHigh, "IP blocked (403)"
	case (aResp != nil && aResp.Status == 404) || (bResp != nil && bResp.Status == 404):
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusRegionBlock, "", core.ConfidenceMedium, "Unavailable in region"
	default:
		res.Status, res.Region, res.Confidence, res.Detail = core.StatusError, "", core.ConfidenceLow, "Probe failed"
	}
	return res
}

// EvalDisneyPlus parses BAMTECH devices API with web fallback.
func EvalDisneyPlus(apiResp, webResp *core.Response) core.Result {
	res := core.Result{ID: "disneyplus", Group: "global", Name: "Disney+"}
	if apiResp != nil {
		if apiResp.Status == 200 {
			var payload struct {
				Extensions struct {
					SDK struct {
						CountryCode string `json:"countryCode"`
						Session     struct {
							InSupportedLocation *bool `json:"inSupportedLocation"`
							Location            struct {
								CountryCode string `json:"countryCode"`
							} `json:"location"`
						} `json:"session"`
					} `json:"sdk"`
				} `json:"extensions"`
			}
			if err := json.Unmarshal([]byte(apiResp.Body), &payload); err == nil && payload.Extensions.SDK.Session.InSupportedLocation != nil {
				cc := core.NormalizeRegion(nonEmpty(payload.Extensions.SDK.Session.Location.CountryCode, payload.Extensions.SDK.CountryCode))
				res.Region = cc
				if *payload.Extensions.SDK.Session.InSupportedLocation {
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceHigh, "BAMTECH API unlocked", "inSupportedLocation=true; cc="+cc
				} else {
					res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region", "inSupportedLocation=false; cc="+cc
				}
				return res
			}
		} else if apiResp.Status == 401 || strings.Contains(strings.ToLower(apiResp.Body), "invalid_token") || strings.Contains(strings.ToLower(apiResp.Body), "unauthorized") {
			// Public client bearer rejected/rotated — report ERROR, never false REGION_BLOCK.
			res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Public client token rejected/rotated", fmt.Sprintf("bamgrid=%d", apiResp.Status)
			return res
		} else if apiResp.Status == 403 {
			detail := "BAMTECH API 403"
			bl := strings.ToLower(apiResp.Body)
			if strings.Contains(bl, "unreliable-location") || strings.Contains(bl, "vpn") {
				detail = "VPN/proxy detected"
			}
			res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceHigh, detail, "bamgrid=403"
			return res
		}
	}
	if webResp != nil {
		if strings.Contains(strings.ToLower(webResp.FinalURL), "preview") || strings.Contains(strings.ToLower(webResp.Body), "not available in your region") {
			res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceMedium, "Web geo-restricted"
			return res
		}
		if webResp.Status == 200 {
			res.Status, res.Confidence, res.Detail = core.StatusUnlocked, core.ConfidenceMedium, "Web accessible"
			return res
		}
	}
	res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
	return res
}

// spotifyUnlaunched lists markets where Spotify has not launched (per its
// published availability list). It is only used to tell a genuine
// unsupported-region answer apart from a signup-validation failure: a
// status=320 for a launched market (e.g. US/JP) is the latter, not REGION.
var reSpotifyCC = regexp.MustCompile(`spotify\.com/([a-z]{2})(?:-[a-z]{2})?/`)

var spotifyUnlaunched = map[string]bool{
	"AF": true, "CN": true, "CU": true, "IR": true,
	"KP": true, "MM": true, "RU": true, "SY": true,
}

// EvalSpotify parses Spotify public signup eligibility response.
// is_country_launched is a pointer: absent is not the same as false.
// A bare status=320 (validation/captcha-style rejection of the incomplete
// signup form) must never be reported as REGION_BLOCK for a launched
// market — that false-negatived both US and JP exits.
// spotifyCountry extracts a launched-market country code from the
// storefront redirect URL or page body. Language paths (/en/) and
// non-ISO codes are rejected; /uk/ maps to GB.
func spotifyCountry(finalURL, body string) string {
	cc := ""
	if m := reSpotifyCC.FindStringSubmatch(finalURL); len(m) > 1 {
		cc = core.NormalizeRegion(m[1])
	}
	if cc == "" || cc == "EN" {
		if m := reSpotifyBodyCC.FindStringSubmatch(body); len(m) > 1 {
			cc = core.NormalizeRegion(m[1])
		}
	}
	if cc == "UK" {
		cc = "GB"
	}
	if !isoAlpha2[cc] {
		return ""
	}
	return cc
}

var reSpotifyBodyCC = regexp.MustCompile(`"(?:country|countryCode)"\s*:\s*"([A-Za-z]{2})"`)

// isoAlpha2 is the ISO 3166-1 alpha-2 code set (plus XK user-assigned).
var isoAlpha2 = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range strings.Fields("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK") {
		m[c] = true
	}
	return m
}()

func EvalSpotify(resp *core.Response) core.Result {
	res := core.Result{ID: "spotify", Group: "global", Name: "Spotify"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Network error (request failed)"
		return res
	}
	if resp.Status == 401 || strings.Contains(strings.ToLower(resp.Body), "invalid_key") || strings.Contains(strings.ToLower(resp.Body), "invalid api key") {
		// Public signup key rejected/rotated — report ERROR, never false REGION_BLOCK.
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Public client key rejected/rotated", fmt.Sprintf("http=%d", resp.Status)
		return res
	}
	if resp.Status == 403 {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceHigh, "IP blocked (403)", "http=403"
		return res
	}
	if resp.Status == 429 {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusChallenge, core.ConfidenceMedium, "Rate limited (429)", "http=429"
		return res
	}
	var payload struct {
		Status            int    `json:"status"`
		Country           string `json:"country"`
		IsCountryLaunched *bool  `json:"is_country_launched"`
	}
	if err := json.Unmarshal([]byte(resp.Body), &payload); err != nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
		return res
	}
	reg := core.NormalizeRegion(payload.Country)
	res.Region = reg
	launched := "absent"
	if payload.IsCountryLaunched != nil {
		launched = fmt.Sprintf("%v", *payload.IsCountryLaunched)
	}
	ev := fmt.Sprintf("status=%d; launched=%s; cc=%s", payload.Status, launched, nonEmpty(reg, "?"))
	switch {
	case payload.IsCountryLaunched != nil && *payload.IsCountryLaunched && reg != "":
		// Launched flag is authoritative; status codes vary by flow.
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceHigh, "Signup API unlocked", ev
	case payload.IsCountryLaunched != nil && !*payload.IsCountryLaunched:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Country not launched", ev
	case payload.Status == 311 && reg != "":
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceMedium, "Signup API unlocked (311)", ev
	case payload.Status == 320 && spotifyUnlaunched[reg]:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region (320)", ev
	case payload.Status == 320:
		// Launched (or unknown) market + 320 = the incomplete-form
		// validation rejected the probe, not a geo verdict.
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Signup validation rejected probe (320)", ev
	case payload.Status == 0:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Unexpected API schema / key rotated", fmt.Sprintf("http=%d", resp.Status)
	default:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, fmt.Sprintf("Unexpected status (%d)", payload.Status), ev
	}
	return res
}

// EvalDazn parses DAZN misl/v5/Startup response.
func EvalDazn(resp *core.Response) core.Result {
	res := core.Result{ID: "dazn", Group: "global", Name: "DAZN"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
		return res
	}
	if resp.Status == 401 || strings.Contains(strings.ToLower(resp.Body), "invalid_key") || strings.Contains(strings.ToLower(resp.Body), "invalid api key") {
		// Public signup key rejected/rotated — report ERROR, never false REGION_BLOCK.
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Public client key rejected/rotated", fmt.Sprintf("http=%d", resp.Status)
		return res
	}
	if resp.Status == 403 {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceHigh, "IP blocked (403)", "http=403"
		return res
	}
	var payload struct {
		Region struct {
			IsAllowed         bool   `json:"isAllowed"`
			DisallowedReason  string `json:"disallowedReason"`
			GeolocatedCountry string `json:"geolocatedCountry"`
		} `json:"region"`
	}
	if err := json.Unmarshal([]byte(resp.Body), &payload); err != nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
		return res
	}
	reg := core.NormalizeRegion(payload.Region.GeolocatedCountry)
	res.Region = reg
	if payload.Region.IsAllowed {
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceHigh, "Startup API unlocked", "isAllowed=true; cc="+reg
	} else {
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, nonEmpty(payload.Region.DisallowedReason, "Unsupported region")
		res.Evidence = "isAllowed=false"
	}
	return res
}

// EvalYouTubePremium checks INNERTUBE_CONTEXT_GL and catches CN geo-shift.
func EvalYouTubePremium(resp *core.Response) core.Result {
	res := core.Result{ID: "youtube-premium", Group: "global", Name: "YouTube Premium"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
		return res
	}
	// INNERTUBE_CONTEXT_GL is the serving region; a generic "countryCode"
	// elsewhere in the page (e.g. US defaults) must not override it.
	var gl string
	if m := reYTGL.FindStringSubmatch(resp.Body); len(m) > 1 {
		gl = core.NormalizeRegion(m[1])
	} else if m := reYTGLAlt.FindStringSubmatch(resp.Body); len(m) > 1 {
		gl = core.NormalizeRegion(m[1])
	}
	res.Region = gl
	switch {
	case gl == "CN":
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Routed to CN (geo-shifted!)", "GL=CN"
	case gl == "" && reYTNoPrem.MatchString(resp.Body):
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, core.ConfidenceHigh, "Premium unavailable", "GL="+nonEmpty(gl, "?")
	case resp.Status == 429 || strings.Contains(strings.ToLower(resp.Body), "unusual traffic"):
		res.Status, res.Confidence, res.Detail = core.StatusChallenge, core.ConfidenceHigh, "Google captcha / 429"
	case resp.Status == 200:
		conf := core.ConfidenceMedium
		if gl != "" {
			conf = core.ConfidenceHigh
		}
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, conf, "Premium eligible", "GL="+nonEmpty(gl, "?")
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
	}
	return res
}

// EvalTikTok: an extracted serving region on HTTP 200 wins; generic JS bundle
// strings like "currently unavailable" false-negatived JP/US exits and are ignored.
func EvalTikTok(resp *core.Response) core.Result {
	res := core.Result{ID: "tiktok", Group: "global", Name: "TikTok"}
	if resp == nil {
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Network error (request failed)"
		return res
	}
	var reg string
	if m := reTTRegion.FindStringSubmatch(resp.Body); len(m) > 1 {
		reg = core.NormalizeRegion(m[1])
	}
	res.Region = reg
	bl := strings.ToLower(resp.Body)
	explicitBlock := strings.Contains(bl, "not available in your country") || strings.Contains(bl, "not available in your region")
	switch {
	case resp.Status == 200 && reg != "" && !explicitBlock:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, core.ConfidenceHigh, "Full access", "reg="+reg
	case explicitBlock:
		res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Region blocked"
	case resp.Status == 403 || resp.Status == 451:
		res.Status, res.Confidence, res.Detail = core.StatusIPBlocked, core.ConfidenceHigh, fmt.Sprintf("Blocked (%d)", resp.Status)
	case resp.Status == 200:
		res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceLow, "Accessible (region unverified)"
	default:
		res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, fmt.Sprintf("HTTP %d", resp.Status)
	}
	return res
}

// EvalMax judges the bootstrap + /users/me + web-redirect trio.
// A redirect to hbomax.com is NOT a geo verdict: the US service rebranded
// back to HBO Max, so max.com redirects there for US exits too — treating
// that host as REGION_BLOCK false-negatived a verified US territory.
// Only explicit geo markers (geo-availability / GateOutOfRegion /
// "not available in your region" / "uncharted territory") mean REGION.
func EvalMax(bootResp, meResp, webResp *core.Response) core.Result {
	res := core.Result{ID: "max", Group: "global", Name: "Max (HBO Max)"}
	var boot struct {
		Routing struct {
			Domain     string `json:"domain"`
			Tenant     string `json:"tenant"`
			Env        string `json:"env"`
			HomeMarket string `json:"homeMarket"`
		} `json:"routing"`
	}
	if bootResp != nil {
		_ = json.Unmarshal([]byte(bootResp.Body), &boot)
	}
	home := core.NormalizeRegion(boot.Routing.HomeMarket)
	var me struct {
		Data struct {
			Attributes struct {
				CurrentLocationTerritory string `json:"currentLocationTerritory"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if meResp != nil {
		_ = json.Unmarshal([]byte(meResp.Body), &me)
	}
	reg := core.NormalizeRegion(me.Data.Attributes.CurrentLocationTerritory)

	geo := false
	loc := ""
	if webResp != nil {
		loc = webResp.Headers.Get("Location")
		hay := strings.ToLower(loc + "\n" + webResp.FinalURL + "\n" + webResp.Body)
		for _, marker := range []string{"geo-availability", "gateoutofregion", "not available in your region", "not available in your country", "uncharted territory"} {
			if strings.Contains(hay, marker) {
				geo = true
				break
			}
		}
	}
	ev := fmt.Sprintf("territory=%s; home=%s; loc=%s", nonEmpty(reg, "?"), nonEmpty(home, "?"), nonEmpty(loc, "-"))
	switch {
	case geo:
		res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusRegionBlock, nonEmpty(reg, home), core.ConfidenceHigh, "Geo-restricted", ev
	case reg != "":
		res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, reg, core.ConfidenceHigh, "3-step API unlocked", ev
	case home != "":
		res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusPartial, home, core.ConfidenceMedium, "Home market routed (territory unverified)", ev
	case bootResp != nil && (bootResp.Status == 403 || bootResp.Status == 451):
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusIPBlocked, core.ConfidenceMedium, fmt.Sprintf("Bootstrap blocked (%d)", bootResp.Status), ev
	case bootResp != nil && bootResp.Status == 200:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Bootstrap schema changed (no routing)", ev
	case bootResp != nil:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, fmt.Sprintf("Bootstrap HTTP %d", bootResp.Status), ev
	default:
		res.Status, res.Confidence, res.Detail, res.Evidence = core.StatusError, core.ConfidenceLow, "Network error (bootstrap failed)", ev
	}
	return res
}

func globalProbes() []core.Probe {
	return []core.Probe{
		{
			ID: "netflix", Group: "global", Name: "Netflix", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				var wg sync.WaitGroup
				var aR, bR, oR *core.Response
				wg.Add(3)
				go func() { defer wg.Done(); aR, _ = client.Get(ctx, "https://www.netflix.com/title/70143836") }()
				go func() { defer wg.Done(); bR, _ = client.Get(ctx, "https://www.netflix.com/title/81280792") }()
				go func() { defer wg.Done(); oR, _ = client.Get(ctx, "https://www.netflix.com/title/80018499") }()
				wg.Wait()
				r := EvalNetflix(aR, bR, oR)
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "disneyplus", Group: "global", Name: "Disney+", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				var wg sync.WaitGroup
				var aR, wR *core.Response
				wg.Add(2)
				go func() {
					defer wg.Done()
					aR, _ = client.Post(ctx, "https://disney.api.edge.bamgrid.com/devices", "application/json; charset=UTF-8",
						`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`,
						map[string]string{
							// Public frontend browser client token embedded in Disney+ web app (not a private secret).
							"Authorization": "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84",
							"Accept":        "application/json",
						})
				}()
				go func() { defer wg.Done(); wR, _ = client.Get(ctx, "https://www.disneyplus.com/") }()
				wg.Wait()
				r := EvalDisneyPlus(aR, wR)
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "youtube-premium", Group: "global", Name: "YouTube Premium", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, _ := client.Get(ctx, "https://www.youtube.com/premium", map[string]string{"Cookie": "CONSENT=YES+1"})
				r := EvalYouTubePremium(resp)
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "youtube-cdn", Group: "global", Name: "YouTube CDN",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://redirector.googlevideo.com/report_mapping")
				lat := time.Since(start).Milliseconds()
				if err != nil || resp == nil {
					return core.Result{ID: "youtube-cdn", Group: "global", Name: "YouTube CDN", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: "Probe failed", LatencyMs: lat}
				}
				if m := reYTCDN.FindStringSubmatch(resp.Body); len(m) > 1 {
					return core.Result{ID: "youtube-cdn", Group: "global", Name: "YouTube CDN", Status: core.StatusUnlocked, Confidence: core.ConfidenceHigh, Detail: "POP: " + m[1], Evidence: "node=" + m[1], LatencyMs: lat}
				}
				return core.Result{ID: "youtube-cdn", Group: "global", Name: "YouTube CDN", Status: core.StatusPartial, Confidence: core.ConfidenceLow, Detail: "Connected", LatencyMs: lat}
			},
		},
		{
			ID: "spotify", Group: "global", Name: "Spotify", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				// Uses Spotify's public web signup form client key (not a private secret).
				body := fmt.Sprintf("birth_day=15&birth_month=06&birth_year=1998&collect_personal_info=undefined&creation_flow=&creation_point=https%%3A%%2F%%2Fwww.spotify.com%%2F&displayname=vx_%s&gender=neutral&iagree=1&key=a1e486e2729f46d6bb368d6b2bcda326&platform=www&referrer=&send-email=0&thirdpartyemail=0&identifier_token=%s", randomHex(4), randomB64(24))
				hdr := map[string]string{
					"Cache-Control": "no-cache",
					"Accept":        "application/json",
					"Origin":        "https://www.spotify.com",
					"Referer":       "https://www.spotify.com/",
				}
				resp, _ := client.Post(ctx, "https://spclient.wg.spotify.com/signup/public/v1/account", "application/x-www-form-urlencoded", body, hdr)
				if resp == nil && ctx.Err() == nil {
					resp, _ = client.Post(ctx, "https://spclient.wg.spotify.com/signup/public/v1/account", "application/x-www-form-urlencoded", body, hdr)
				}
				r := EvalSpotify(resp)
				if r.Status == core.StatusError && ctx.Err() == nil {
					// Signup validation rejects the probe form outright on
					// many exits (status=320) even where Spotify works.
					// Fall back to the storefront country redirect:
					// www.spotify.com sends launched markets to /<cc>/.
					webHdr := map[string]string{"Accept-Language": "en-US,en;q=0.9"}
					if web, err := client.Get(ctx, "https://www.spotify.com/", webHdr); err == nil && web != nil && web.Status == 200 {
						cc := spotifyCountry(web.FinalURL, web.Body)
						if cc != "" {
							if spotifyUnlaunched[cc] {
								r.Status, r.Region, r.Confidence, r.Detail, r.Evidence = core.StatusRegionBlock, cc, core.ConfidenceMedium, "Country not launched (storefront)", "cc="+cc
							} else if cc != "" {
								r.Status, r.Region, r.Confidence, r.Detail, r.Evidence = core.StatusUnlocked, cc, core.ConfidenceMedium, "Storefront country redirect", "cc="+cc
							}
						}
					}
				}
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "max", Group: "global", Name: "Max (HBO Max)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				deviceID, clientID := randomUUID(), randomUUID()
				hdr := map[string]string{
					"x-device-info":  fmt.Sprintf("beam/5.0.0 (desktop/desktop; Windows/10; %s/%s)", deviceID, clientID),
					"x-disco-client": "WEB:10:beam:5.2.1",
					"x-disco-params": "realm=bolt",
				}
				res := core.Result{ID: "max", Group: "global", Name: "Max (HBO Max)"}
				r1, err := client.Get(ctx, "https://default.any-any.prd.api.max.com/token?realm=bolt&deviceId="+deviceID, hdr)
				if (err != nil || r1 == nil) && ctx.Err() == nil {
					r1, err = client.Get(ctx, "https://default.any-any.prd.api.max.com/token?realm=bolt&deviceId="+deviceID, hdr)
				}
				if err != nil || r1 == nil {
					res.Status, res.Confidence, res.Detail, res.LatencyMs = core.StatusError, core.ConfidenceLow, "Network error (token request failed)", time.Since(start).Milliseconds()
					return res
				}
				if r1.Status == 403 || r1.Status == 451 {
					res.Status, res.Confidence, res.Detail, res.Evidence, res.LatencyMs = core.StatusIPBlocked, core.ConfidenceMedium, fmt.Sprintf("Token blocked (%d)", r1.Status), fmt.Sprintf("http=%d", r1.Status), time.Since(start).Milliseconds()
					return res
				}
				var tok struct {
					Data struct {
						Attributes struct {
							Token string `json:"token"`
						} `json:"attributes"`
					} `json:"data"`
				}
				_ = json.Unmarshal([]byte(r1.Body), &tok)
				if tok.Data.Attributes.Token == "" {
					res.Status, res.Confidence, res.Detail, res.LatencyMs = core.StatusError, core.ConfidenceLow, "No session token", time.Since(start).Milliseconds()
					return res
				}
				authHdr := make(map[string]string, len(hdr)+1)
				for k, v := range hdr {
					authHdr[k] = v
				}
				authHdr["Cookie"] = "st=" + tok.Data.Attributes.Token

				r2, _ := client.Post(ctx, "https://default.any-any.prd.api.max.com/session-context/headwaiter/v1/bootstrap", "application/json", "{}", authHdr)
				if r2 == nil && ctx.Err() == nil {
					r2, _ = client.Post(ctx, "https://default.any-any.prd.api.max.com/session-context/headwaiter/v1/bootstrap", "application/json", "{}", authHdr)
				}
				var boot struct {
					Routing struct {
						Domain     string `json:"domain"`
						Tenant     string `json:"tenant"`
						Env        string `json:"env"`
						HomeMarket string `json:"homeMarket"`
					} `json:"routing"`
				}
				if r2 != nil {
					_ = json.Unmarshal([]byte(r2.Body), &boot)
				}
				var r3 *core.Response
				if boot.Routing.Domain != "" && boot.Routing.Tenant != "" && boot.Routing.Env != "" && boot.Routing.HomeMarket != "" {
					meURL := fmt.Sprintf("https://default.%s-%s.%s.%s/users/me", boot.Routing.Tenant, boot.Routing.HomeMarket, boot.Routing.Env, boot.Routing.Domain)
					r3, _ = client.Get(ctx, meURL, authHdr)
				}
				r4, _ := client.Do(ctx, "https://www.max.com/", core.RequestOptions{FollowRedirects: core.BoolPtr(false)})
				res = EvalMax(r2, r3, r4)
				res.LatencyMs = time.Since(start).Milliseconds()
				return res
			},
		},
		{
			ID: "dazn", Group: "global", Name: "DAZN",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, _ := client.Post(ctx, "https://startup.core.indazn.com/misl/v5/Startup", "application/json",
					`{"LandingPageKey":"generic","Languages":"en-US,en","Platform":"web","PlatformAttributes":{},"Manufacturer":"","PromoCode":"","Version":"2"}`)
				r := EvalDazn(resp)
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "tiktok", Group: "global", Name: "TikTok", Quick: true,
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, _ := client.Get(ctx, "https://www.tiktok.com/explore")
				r := EvalTikTok(resp)
				r.LatencyMs = time.Since(start).Milliseconds()
				return r
			},
		},
		{
			ID: "primevideo", Group: "global", Name: "Amazon Prime Video",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://www.primevideo.com/")
				lat := time.Since(start).Milliseconds()
				res := core.Result{ID: "primevideo", Group: "global", Name: "Amazon Prime Video", LatencyMs: lat}
				if err != nil || resp == nil {
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
					return res
				}
				if m := rePrimeTerr.FindStringSubmatch(resp.Body); len(m) > 1 {
					reg := core.NormalizeRegion(m[1])
					res.Status, res.Region, res.Confidence, res.Detail, res.Evidence = core.StatusUnlocked, reg, core.ConfidenceHigh, "Territory verified", "territory="+reg
					return res
				}
				if strings.Contains(strings.ToLower(resp.Body), "not available in your country") {
					res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceHigh, "Unsupported region"
					return res
				}
				res.Status, res.Confidence, res.Detail = core.StatusPartial, core.ConfidenceLow, "No territory field"
				return res
			},
		},
		{
			ID: "apple", Group: "global", Name: "Apple Region (pep/gcc)",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://gspe1-ssl.ls.apple.com/pep/gcc")
				lat := time.Since(start).Milliseconds()
				if err != nil || resp == nil {
					return core.Result{ID: "apple", Group: "global", Name: "Apple Region (pep/gcc)", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: "Probe failed", LatencyMs: lat}
				}
				reg := core.NormalizeRegion(resp.Body)
				if reg != "" {
					return core.Result{ID: "apple", Group: "global", Name: "Apple Region (pep/gcc)", Status: core.StatusUnlocked, Region: reg, Confidence: core.ConfidenceHigh, Detail: "Region: " + reg, Evidence: "raw=" + reg, LatencyMs: lat}
				}
				return core.Result{ID: "apple", Group: "global", Name: "Apple Region (pep/gcc)", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: "Unparsed", LatencyMs: lat}
			},
		},
		{
			ID: "crunchyroll", Group: "global", Name: "Crunchyroll",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Post(ctx, "https://www.crunchyroll.com/auth/v1/token", "application/x-www-form-urlencoded", "grant_type=client_id", map[string]string{"Authorization": "Basic Y3Jfd2ViOg=="})
				lat := time.Since(start).Milliseconds()
				res := core.Result{ID: "crunchyroll", Group: "global", Name: "Crunchyroll", LatencyMs: lat}
				if err != nil || resp == nil {
					res.Status, res.Confidence, res.Detail = core.StatusError, core.ConfidenceLow, "Probe failed"
					return res
				}
				if m := reCrunchyCC.FindStringSubmatch(resp.Body); len(m) > 1 {
					cc := core.NormalizeRegion(m[1])
					res.Region, res.Confidence, res.Evidence = cc, core.ConfidenceHigh, "country="+cc
					if cc == "US" {
						res.Status, res.Detail = core.StatusUnlocked, "Auth API US unlocked"
					} else {
						res.Status, res.Detail = core.StatusPartial, "Region: "+cc
					}
					return res
				}
				res.Status, res.Confidence, res.Detail = core.StatusRegionBlock, core.ConfidenceMedium, "Restricted"
				return res
			},
		},
		{
			ID: "bbc-iplayer", Group: "global", Name: "BBC iPlayer",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://open.live.bbc.co.uk/mediaselector/6/select/version/2.0/mediaset/pc/vpid/bbc_one_london/format/json/jsfunc/JS_callbacks0")
				lat := time.Since(start).Milliseconds()
				if err == nil && resp != nil && resp.Status == 200 && !strings.Contains(strings.ToLower(resp.Body), "geolocation") {
					return core.Result{ID: "bbc-iplayer", Group: "global", Name: "BBC iPlayer", Status: core.StatusUnlocked, Region: "GB", Confidence: core.ConfidenceHigh, Detail: "UK unlocked", Evidence: "mediaselector=ok", LatencyMs: lat}
				}
				return core.Result{ID: "bbc-iplayer", Group: "global", Name: "BBC iPlayer", Status: core.StatusRegionBlock, Confidence: core.ConfidenceHigh, Detail: "UK only", LatencyMs: lat}
			},
		},
		{
			ID: "wikipedia", Group: "global", Name: "Wikipedia Editability",
			Run: func(ctx context.Context, client *core.Client) core.Result {
				start := time.Now()
				resp, err := client.Get(ctx, "https://en.wikipedia.org/w/index.php?title=Wikipedia:Sandbox&action=edit")
				lat := time.Since(start).Milliseconds()
				if err != nil || resp == nil {
					return core.Result{ID: "wikipedia", Group: "global", Name: "Wikipedia Editability", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: "Probe failed", LatencyMs: lat}
				}
				bl := strings.ToLower(resp.Body)
				if resp.Status == 429 || strings.Contains(bl, "banned") || strings.Contains(bl, "currently blocked") {
					return core.Result{ID: "wikipedia", Group: "global", Name: "Wikipedia Editability", Status: core.StatusIPBlocked, Confidence: core.ConfidenceHigh, Detail: "IP range blocked", Evidence: fmt.Sprintf("http=%d", resp.Status), LatencyMs: lat}
				}
				if resp.Status == 200 {
					return core.Result{ID: "wikipedia", Group: "global", Name: "Wikipedia Editability", Status: core.StatusUnlocked, Confidence: core.ConfidenceHigh, Detail: "Editable (clean IP)", Evidence: "http=200", LatencyMs: lat}
				}
				return core.Result{ID: "wikipedia", Group: "global", Name: "Wikipedia Editability", Status: core.StatusError, Confidence: core.ConfidenceLow, Detail: fmt.Sprintf("HTTP %d", resp.Status), LatencyMs: lat}
			},
		},
		// Basic homepage/CF-trace probes: strictly REACHABLE (playback/entitlement unverified), confidence=low, excluded from totals & scores.
		makeCFTraceProbe("paramount", "global", "", "Paramount+", "https://www.paramountplus.com/", nil, regexp.MustCompile(`(?i)intl/|not available in your`), core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("hulu", "global", "", "Hulu", "https://www.hulu.com/", nil, regexp.MustCompile(`(?i)not available in your region`), core.StatusRegionBlock, "US only", false, true),
		makeCFTraceProbe("peacock", "global", "", "Peacock", "https://www.peacocktv.com/", nil, regexp.MustCompile(`(?i)unavailable|not available in your region`), core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("discovery", "global", "", "Discovery+", "https://www.discoveryplus.com/", nil, regexp.MustCompile(`(?i)not available in your|unavailable`), core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("starz", "global", "", "Starz", "https://www.starz.com/", nil, regexp.MustCompile(`(?i)not available in your`), core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("tubi", "global", "", "Tubi TV", "https://tubitv.com/", nil, regexp.MustCompile(`(?i)unavailable in your region|not available`), core.StatusRegionBlock, "Geo-restricted", false, true),
		makeCFTraceProbe("twitch", "global", "", "Twitch", "https://www.twitch.tv/", nil, nil, "", "", false, true),
		makeCFTraceProbe("steam", "global", "", "Steam Store", "https://store.steampowered.com/", nil, nil, "", "", false, true),
		makeCFTraceProbe("reddit", "global", "", "Reddit (IDC Risk)", "https://www.reddit.com/", nil, regexp.MustCompile(`(?i)whoa there, pardner|Your request has been blocked`), core.StatusIPBlocked, "IDC IP blocked", false, true),
	}
}
