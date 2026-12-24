package core

import (
	"regexp"
	"strings"
)

var (
	alpha3ToAlpha2 = map[string]string{
		"USA": "US", "GBR": "GB", "JPN": "JP", "KOR": "KR", "TWN": "TW", "HKG": "HK", "MAC": "MO", "CHN": "CN",
		"SGP": "SG", "MYS": "MY", "THA": "TH", "VNM": "VN", "IDN": "ID", "PHL": "PH", "IND": "IN", "PAK": "PK",
		"AUS": "AU", "NZL": "NZ", "CAN": "CA", "MEX": "MX", "BRA": "BR", "ARG": "AR", "CHL": "CL", "COL": "CO",
		"DEU": "DE", "FRA": "FR", "NLD": "NL", "BEL": "BE", "CHE": "CH", "AUT": "AT", "SWE": "SE", "NOR": "NO",
		"DNK": "DK", "FIN": "FI", "IRL": "IE", "ITA": "IT", "ESP": "ES", "PRT": "PT", "POL": "PL", "CZE": "CZ",
		"ROU": "RO", "HUN": "HU", "GRC": "GR", "TUR": "TR", "UKR": "UA", "RUS": "RU", "ISR": "IL", "ARE": "AE",
		"SAU": "SA", "ZAF": "ZA", "EGY": "EG", "NGA": "NG",
	}

	CallingToAlpha2 = map[int]string{
		86: "CN", 852: "HK", 853: "MO", 886: "TW", 81: "JP", 82: "KR", 65: "SG",
		60: "MY", 66: "TH", 84: "VN", 62: "ID", 63: "PH", 1: "US", 44: "GB",
	}

	OpenAIUnsupported   = map[string]bool{"CN": true, "HK": true, "MO": true, "RU": true, "BY": true, "IR": true, "KP": true, "SY": true, "CU": true, "VE": true}
	ClaudeUnsupported   = map[string]bool{"CN": true, "HK": true, "MO": true, "RU": true, "BY": true, "IR": true, "KP": true, "SY": true, "CU": true, "VE": true}
	GeminiUnsupported   = map[string]bool{"CN": true, "HK": true, "MO": true, "RU": true, "BY": true, "IR": true, "KP": true, "SY": true, "CU": true}
	SanctionsRestricted = map[string]bool{"CN": true, "RU": true, "IR": true, "KP": true, "CU": true, "SY": true}

	reAlpha2      = regexp.MustCompile(`^[A-Z]{2}$`)
	reCFTurnstile = regexp.MustCompile(`(?i)Just a moment\.\.\.|_cf_chl_opt|challenge-platform/h/|cf-turnstile|Enable JavaScript and cookies to continue`)
	reCFWAF       = regexp.MustCompile(`(?i)Attention Required! \| Cloudflare|Sorry, you have been blocked`)
	reCFBlockCode = regexp.MustCompile(`(?i)error code:\s*(1020|1015)|Access denied`)
)

// NormalizeRegion normalizes ISO 3166-1 alpha-2 or alpha-3 country codes to uppercase alpha-2.
func NormalizeRegion(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if c == "" {
		return ""
	}
	if reAlpha2.MatchString(c) {
		return c
	}
	if len(c) == 3 {
		if a2, ok := alpha3ToAlpha2[c]; ok {
			return a2
		}
	}
	return ""
}

// ParseTrace parses a Cloudflare /cdn-cgi/trace response body into key/value pairs.
func ParseTrace(body string) map[string]string {
	out := make(map[string]string, 16)
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// DetectCloudflareChallenge returns a non-empty reason when a response is a CF challenge or WAF block.
func DetectCloudflareChallenge(resp *Response) string {
	if resp == nil {
		return ""
	}
	if strings.Contains(strings.ToLower(resp.Headers.Get("cf-mitigated")), "challenge") {
		return "cf-mitigated:challenge"
	}
	if reCFTurnstile.MatchString(resp.Body) {
		return "CF Turnstile / JS Challenge"
	}
	if reCFWAF.MatchString(resp.Body) {
		return "CF WAF Block"
	}
	server := strings.ToLower(resp.Headers.Get("server"))
	if strings.Contains(server, "cloudflare") && (resp.Status == 403 || resp.Status == 429 || resp.Status == 503) {
		if reCFBlockCode.MatchString(resp.Body) {
			return "CF Block"
		}
		return "CF " + strings.TrimSpace(resp.StatusText)
	}
	return ""
}
