package core

import (
	"fmt"
	"strings"
)

func scoreGroup(results []Result, group string) *int {
	var total, pts float64
	for _, r := range results {
		if r.Group != group || r.Status == StatusReachable {
			continue // REACHABLE (homepage/cf-trace only) is excluded from unlock scores
		}
		total++
		switch r.Status {
		case StatusUnlocked:
			pts += 1.0
		case StatusPartial:
			pts += 0.55
		case StatusChallenge:
			pts += 0.25
		}
	}
	if total == 0 {
		return nil
	}
	v := int((pts/total)*100 + 0.5)
	return &v
}

// CountResults tallies statuses while separating REACHABLE from verified unlocks.
func CountResults(results []Result) Counts {
	var c Counts
	for _, r := range results {
		switch r.Status {
		case StatusUnlocked:
			c.Unlocked++
		case StatusPartial:
			c.Partial++
		case StatusReachable:
			c.Reachable++
		case StatusChallenge:
			c.Challenge++
		case StatusRegionBlock:
			c.RegionBlock++
		case StatusIPBlocked:
			c.IPBlocked++
		default:
			c.Error++
		}
	}
	return c
}

// Analyze performs cross-platform region consistency audit, scoring, and routing advice.
func Analyze(info IPInfo, results []Result) Analysis {
	regions := make(map[string]string)
	if info.GeoCountry != "" {
		regions["GeoIP"] = info.GeoCountry
	}
	if info.CFLoc != "" {
		regions["Cloudflare"] = info.CFLoc
	}

	byID := make(map[string]Result, len(results))
	for _, r := range results {
		byID[r.ID] = r
	}
	for _, pair := range [][2]string{
		{"chatgpt", "ChatGPT"},
		{"claude", "Claude"},
		{"netflix", "Netflix"},
		{"disneyplus", "Disney+"},
		{"youtube-premium", "YouTube"},
		{"spotify", "Spotify"},
		{"apple", "Apple"},
	} {
		if r, ok := byID[pair[0]]; ok && r.Region != "" && r.Status != StatusError && r.Status != StatusReachable {
			regions[pair[1]] = r.Region
		}
	}

	distinct := make(map[string]bool)
	for _, v := range regions {
		distinct[v] = true
	}

	var warnings, advice []string
	if yt, ok := byID["youtube-premium"]; ok && yt.Region == "CN" {
		warnings = append(warnings, "YouTube GL=CN detected (geo-shifted to Mainland China); route Google/YouTube through a clean egress.")
	}
	if len(distinct) > 1 {
		parts := make([]string, 0, len(regions))
		for k, v := range regions {
			parts = append(parts, fmt.Sprintf("%s:%s", k, v))
		}
		warnings = append(warnings, "Cross-platform region mismatch ("+strings.Join(parts, ", ")+") — possible DNS unlock or stale GeoIP.")
	}
	if gpt, ok := byID["chatgpt"]; ok && gpt.Status == StatusChallenge {
		advice = append(advice, "ChatGPT hit a Cloudflare challenge; test WARP egress with --warp --compare.")
	}
	if cl, ok := byID["claude"]; ok && (cl.Status == StatusIPBlocked || cl.Status == StatusChallenge) {
		advice = append(advice, "Claude flagged this IP; consider a residential or clean WARP+ route.")
	}
	if rd, ok := byID["reddit"]; ok && rd.Status == StatusIPBlocked {
		advice = append(advice, "Reddit blocked this IP — typical IDC/datacenter reputation signature.")
	}
	if wk, ok := byID["wikipedia"]; ok && wk.Status == StatusIPBlocked {
		advice = append(advice, "Wikipedia blocked anonymous edits from this range — shared proxy/hosting tag detected.")
	}
	if len(warnings) == 0 && len(advice) == 0 {
		advice = append(advice, "Clean egress with consistent geolocation across all sampled platforms.")
	}

	consistency := 100
	if len(distinct) > 1 {
		consistency = max(40, 100-(len(distinct)-1)*15)
	}

	return Analysis{
		Counts: CountResults(results),
		Scores: Scores{
			AI:          scoreGroup(results, "ai"),
			Global:      scoreGroup(results, "global"),
			Asia:        scoreGroup(results, "asia"),
			Consistency: consistency,
		},
		Regions:  regions,
		Warnings: warnings,
		Advice:   advice,
	}
}

// BackfillIPVersion fills missing Result.IPVersion from AuditIP.ExitFamily and marks evidence as inferred.
// Used in proxy mode where the underlying TCP socket terminates at the proxy rather than the target host.
func BackfillIPVersion(results []Result, exitFamily string) {
	if exitFamily == "" {
		return
	}
	for i := range results {
		if results[i].IPVersion != "" {
			continue
		}
		results[i].IPVersion = exitFamily
		tag := "ipVersion=" + exitFamily + "(inferred)"
		if results[i].Evidence == "" {
			results[i].Evidence = tag
		} else if !strings.Contains(results[i].Evidence, "ipVersion=") {
			results[i].Evidence += "; " + tag
		}
	}
}

// playRestricted lists markets Google Play does not serve.
var playRestricted = map[string]bool{"CN": true, "RU": true, "IR": true, "KP": true, "CU": true, "SY": true}

// BackfillPlayRegion upgrades a REACHABLE Google Play result using the
// egress audit country: Play homepage 200 from a served country (not CN)
// means the store is usable there; region is marked inferred from egress IP.
func BackfillPlayRegion(results []Result, geoCountry string) {
	cc := NormalizeRegion(geoCountry)
	if cc == "" || playRestricted[cc] {
		return
	}
	for i := range results {
		if results[i].ID != "google-play" || results[i].Status != StatusReachable {
			continue
		}
		results[i].Status = StatusUnlocked
		results[i].Region = cc
		results[i].Confidence = ConfidenceMedium
		results[i].Detail = "Store reachable; region from egress IP"
		results[i].Evidence = "reg=" + cc + "(inferred from egress IP)"
	}
}

// spotifyUnlaunched lists markets where Spotify has not launched.
var spotifyUnlaunched = map[string]bool{
	"AF": true, "CN": true, "CU": true, "IR": true,
	"KP": true, "MM": true, "RU": true, "SY": true,
}

// BackfillSpotifyRegion upgrades a Spotify probe rejected by signup
// validation (status=320, no country in the response) using the egress
// audit country, same basis as Google Play: Spotify serves nearly every
// market, so a launched-market egress means usable; region is marked
// inferred from egress IP. Unlaunched markets stay ERROR/REGION as-is.
func BackfillSpotifyRegion(results []Result, geoCountry string) {
	cc := NormalizeRegion(geoCountry)
	if cc == "" || spotifyUnlaunched[cc] {
		return
	}
	for i := range results {
		// Only the signup-validation rejection (status=320 in evidence)
		// qualifies; a network error or other failure stays ERROR.
		if results[i].ID != "spotify" || results[i].Status != StatusError ||
			!strings.Contains(results[i].Evidence, "status=320") {
			continue
		}
		results[i].Status = StatusUnlocked
		results[i].Region = cc
		results[i].Confidence = ConfidenceMedium
		results[i].Detail = "Signup API gated; region from egress IP"
		results[i].Evidence += "; reg=" + cc + "(inferred from egress IP)"
	}
}

// CompareFamilyWarning returns a warning when direct and proxy egress use different IP families.
func CompareFamilyWarning(direct, proxy IPInfo) string {
	if direct.ExitFamily != "" && proxy.ExitFamily != "" && direct.ExitFamily != proxy.ExitFamily {
		return fmt.Sprintf("IP family mismatch in compare mode: Direct=%s vs Proxy=%s. Run separate -m 4 and -m 6 audits for strict parity.", direct.ExitFamily, proxy.ExitFamily)
	}
	return ""
}

func statusRank(s Status) int {
	switch s {
	case StatusUnlocked:
		return 5
	case StatusPartial:
		return 4
	case StatusReachable:
		return 3
	case StatusChallenge:
		return 2
	case StatusRegionBlock, StatusIPBlocked:
		return 1
	default:
		return 0
	}
}

// DiffRuns computes the side-by-side delta between Direct and Proxy/WARP runs.
func DiffRuns(direct, proxy RunReport) []DiffRow {
	dm := make(map[string]Result, len(direct.Results))
	pm := make(map[string]Result, len(proxy.Results))
	order := make([]string, 0, len(direct.Results))
	seen := make(map[string]bool)

	for _, r := range direct.Results {
		dm[r.ID] = r
		if !seen[r.ID] {
			seen[r.ID] = true
			order = append(order, r.ID)
		}
	}
	for _, r := range proxy.Results {
		pm[r.ID] = r
		if !seen[r.ID] {
			seen[r.ID] = true
			order = append(order, r.ID)
		}
	}

	rows := make([]DiffRow, 0, len(order))
	for _, id := range order {
		a, hasA := dm[id]
		b, hasB := pm[id]
		row := DiffRow{ID: id, Delta: "="}
		if hasA {
			ac := a
			row.Direct = &ac
			row.Group = a.Group
			row.Name = a.Name
		}
		if hasB {
			bc := b
			row.Proxy = &bc
			if row.Group == "" {
				row.Group = b.Group
			}
			if row.Name == "" {
				row.Name = b.Name
			}
		}
		if hasA && hasB {
			switch {
			case a.Status == StatusError || b.Status == StatusError:
				row.Delta = "?" // ERROR on either side: unknown, never gained/degraded
			case statusRank(b.Status) > statusRank(a.Status):
				row.Delta = "↑"
			case statusRank(b.Status) < statusRank(a.Status):
				row.Delta = "↓"
			case a.Region != "" && b.Region != "" && a.Region != b.Region:
				row.Delta = "⇄"
			}
		}
		rows = append(rows, row)
	}
	return rows
}
