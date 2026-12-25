package render

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) bold(s string) string    { return p.wrap("1", s) }
func (p palette) dim(s string) string     { return p.wrap("2", s) }
func (p palette) green(s string) string   { return p.wrap("32", s) }
func (p palette) yellow(s string) string  { return p.wrap("33", s) }
func (p palette) red(s string) string     { return p.wrap("31", s) }
func (p palette) magenta(s string) string { return p.wrap("35", s) }
func (p palette) cyan(s string) string    { return p.wrap("36", s) }
func (p palette) gray(s string) string    { return p.wrap("90", s) }

func statusMeta(st core.Status) (tag, short, color string) {
	switch st {
	case core.StatusUnlocked:
		return "✓ UNLOCK", "UNLOCK", "green"
	case core.StatusPartial:
		return "◐ PARTIAL", "PARTIAL", "yellow"
	case core.StatusReachable:
		return "~ REACH", "REACH", "cyan"
	case core.StatusChallenge:
		return "◈ SHIELD", "SHIELD", "magenta"
	case core.StatusRegionBlock:
		return "✗ REGION", "REGION", "red"
	case core.StatusIPBlocked:
		return "⊘ BLOCKED", "BLOCKED", "red"
	default:
		return "? ERROR", "ERROR", "gray"
	}
}

func (p palette) colorBy(name, s string) string {
	switch name {
	case "green":
		return p.green(s)
	case "yellow":
		return p.yellow(s)
	case "red":
		return p.red(s)
	case "magenta":
		return p.magenta(s)
	case "cyan":
		return p.cyan(s)
	default:
		return p.gray(s)
	}
}

// subgroupHeader renders a heavy full-width divider so subgroups stand out
// in long tables instead of blending into the rows.
func (p palette) subgroupHeader(sub string) string {
	head := "━━ " + sub + " "
	if n := 76 - len([]rune(head)); n > 0 {
		head += strings.Repeat("━", n)
	}
	return "\n" + p.bold(p.cyan(head)) + "\n"
}

var groupLabels = map[string]string{
	"ip":     "IP & Network",
	"ai":     "AI",
	"global": "Global Streaming",
	"asia":   "Asia-Pacific",
}

// subgroupOf buckets probes into finer classes so long tables stay scannable.
func subgroupOf(id string) string {
	switch id {
	case "chatgpt", "claude", "muse", "gemini", "copilot", "grok", "poe", "metaai", "deepseek", "kimi", "coze":
		return "AI Chat"
	case "sora", "perplexity", "mistral", "aistudio", "notebooklm", "huggingface", "github-copilot", "midjourney", "elevenlabs", "suno":
		return "AI Tools"
	case "netflix", "disneyplus", "youtube-premium", "youtube-cdn", "max", "dazn", "primevideo", "crunchyroll", "bbc-iplayer", "paramount", "hulu", "peacock", "discovery", "starz", "tubi", "appletv", "espnplus":
		return "Streaming"
	case "spotify", "deezer", "tidal":
		return "Music"
	case "tiktok", "twitch", "reddit", "x", "discord", "telegram", "wikipedia":
		return "Social & Community"
	case "google-play", "apple", "steam", "epic", "xbox", "playstation", "binance", "coinbase":
		return "Stores, Games & Finance"
	case "abema", "tver", "dmm", "niconico", "unext", "lemino", "rakutentv", "fod":
		return "Japan"
	case "bahamut", "mytvsuper", "tvbanywhere", "kktv", "litv", "friday":
		return "Taiwan & Hong Kong"
	case "bilibili-zone", "hotstar", "viu", "coupang", "mewatch", "iqiyi-intl", "wetv", "youku", "mangotv":
		return "Other Asia"
	default:
		return ""
	}
}

var subgroupOrder = map[string]int{
	"AI Chat": 1, "AI Tools": 2, "Streaming": 3, "Music": 4,
	"Social & Community": 5, "Stores, Games & Finance": 6,
	"Japan": 7, "Taiwan & Hong Kong": 8, "Other Asia": 9, "": 99,
}

var groupOrder = []string{"ip", "ai", "global", "asia"}

func groupSubtotal(items []core.Result) string {
	unlocked, verified := 0, 0
	for _, r := range items {
		if r.Status == core.StatusUnlocked {
			unlocked++
		}
		if r.Status != core.StatusReachable {
			verified++
		}
	}
	return fmt.Sprintf("(%d/%d unlocked)", unlocked, verified)
}

func scoreText(p palette, name string, val *int) string {
	if val == nil {
		return ""
	}
	return fmt.Sprintf("%s %s", name, p.bold(fmt.Sprintf("%d", *val)))
}

// Table renders a single run report as a clean ANSI table (all sensitive tokens redacted).
func Table(run core.RunReport, useColor, verbose, localDNS bool, activeConns int) string {
	p := palette{on: useColor}
	var sb strings.Builder

	sb.WriteString(p.bold(p.cyan("╔════════════════════════════════════════════════════════════════════════════╗")) + "\n")
	sb.WriteString(p.bold(p.cyan(fmt.Sprintf("║  VeloxUnlock v%-6s · by %-10s │  %-35s║", run.Version, core.Owner, run.Label))) + "\n")
	sb.WriteString(p.bold(p.cyan("╚════════════════════════════════════════════════════════════════════════════╝")) + "\n")

	geo := fallback(run.IPInfo.GeoCountry, fallback(run.IPInfo.CFLoc, "?"))
	fam := ""
	if run.IPInfo.ExitFamily != "" {
		fam = " [" + run.IPInfo.ExitFamily + "]"
	}
	fmt.Fprintf(&sb, "  Exit IP : %s%s (%s)   Geo: %s %s\n", p.bold(run.IPInfo.ExitIP), fam, run.IPInfo.IPType, p.bold(geo), run.IPInfo.GeoCity)
	if run.IPInfo.IPv4 != "" || run.IPInfo.IPv6 != "" {
		fmt.Fprintf(&sb, "  Stacks  : IPv4=%s  │  IPv6=%s\n", fallback(run.IPInfo.IPv4, "-"), fallback(run.IPInfo.IPv6, "-"))
	}
	if run.IPInfo.GeoOrg != "" {
		fmt.Fprintf(&sb, "  ASN/Org : %s\n", run.IPInfo.GeoOrg)
	}
	if run.Proxy != "" {
		dnsState := "on"
		if localDNS {
			dnsState = "off"
		}
		fmt.Fprintf(&sb, "  Proxy   : %s  (remote DNS: %s)\n", core.Redact(run.Proxy), dnsState)
	}

	var scoreParts []string
	for _, s := range []string{
		scoreText(p, "AI(API)", run.Analysis.Scores.AI),
		scoreText(p, "Global(API)", run.Analysis.Scores.Global),
		scoreText(p, "APAC(API)", run.Analysis.Scores.Asia),
		fmt.Sprintf("Consistency %s", p.bold(fmt.Sprintf("%d", run.Analysis.Scores.Consistency))),
	} {
		if s != "" {
			scoreParts = append(scoreParts, s)
		}
	}
	fmt.Fprintf(&sb, "  Scores  : %s\n", strings.Join(scoreParts, "  │  "))
	fmt.Fprintf(&sb, "  Counts  : %d unlocked  │  %d partial  │  %d reachable (unverified)  │  %d blocked/region\n",
		run.Analysis.Counts.Unlocked, run.Analysis.Counts.Partial, run.Analysis.Counts.Reachable, run.Analysis.Counts.RegionBlock+run.Analysis.Counts.IPBlocked)

	for _, grp := range groupOrder {
		var items []core.Result
		for _, r := range run.Results {
			if r.Group == grp {
				items = append(items, r)
			}
		}
		if len(items) == 0 {
			continue
		}
		sort.SliceStable(items, func(i, j int) bool {
			return subgroupOrder[subgroupOf(items[i].ID)] < subgroupOrder[subgroupOf(items[j].ID)]
		})
		sb.WriteString("\n" + p.bold("▸ "+groupLabels[grp]) + " " + p.dim(groupSubtotal(items)) + "\n")
		sb.WriteString(p.dim("  "+strings.Repeat("─", 74)) + "\n")
		lastSub := "\x00"
		for _, r := range items {
			if sub := subgroupOf(r.ID); sub != lastSub {
				lastSub = sub
				if sub != "" {
					sb.WriteString(p.subgroupHeader(sub))
				}
			}
			tag, _, col := statusMeta(r.Status)
			reg := "      "
			if r.Region != "" {
				reg = p.cyan(fmt.Sprintf("%-6s", "["+r.Region+"]"))
			}
			ipv := "  "
			if r.IPVersion != "" {
				ipv = p.dim(r.IPVersion)
			}
			conf := p.gray("○")
			if r.Confidence == core.ConfidenceHigh {
				conf = p.green("●")
			} else if r.Confidence == core.ConfidenceMedium {
				conf = p.yellow("◐")
			}
			fmt.Fprintf(&sb, "  %-24s %s %s %s %s %s  %s\n",
				r.Name, p.colorBy(col, fmt.Sprintf("%-10s", tag)), reg, ipv, conf, p.dim(fmt.Sprintf("%4dms", r.LatencyMs)), r.Detail)
			if verbose && r.Evidence != "" {
				fmt.Fprintf(&sb, "     %s\n", p.gray("└─ "+core.Redact(r.Evidence)))
			}
		}
	}

	if !run.Complete {
		sb.WriteString("\n" + p.yellow(fmt.Sprintf("⚠ Incomplete run (watchdog truncated). Untested probes (%d): %s", len(run.UntestedIDs), strings.Join(run.UntestedIDs, ", "))) + "\n")
	}

	if len(run.Analysis.Warnings) > 0 || len(run.Analysis.Advice) > 0 {
		sb.WriteString("\n" + p.bold("▸ Diagnostics & Routing Advice") + "\n")
		sb.WriteString(p.dim("  "+strings.Repeat("─", 74)) + "\n")
		for _, w := range run.Analysis.Warnings {
			fmt.Fprintf(&sb, "  %s %s\n", p.yellow("⚠"), w)
		}
		for _, a := range run.Analysis.Advice {
			fmt.Fprintf(&sb, "  %s %s\n", p.cyan("•"), a)
		}
	}

	fmt.Fprintf(&sb, "\n%s\n", p.dim(fmt.Sprintf("Done in %.2fs  │  %d reqs  │  peak conc %d  │  %s  │  complete=%v  │  active sockets %d",
		float64(run.Meta.ElapsedMs)/1000.0, run.Meta.Requests, run.Meta.PeakConcurrency, run.Meta.TLSFingerprint, run.Complete, activeConns)))
	return sb.String()
}

// CompareTable renders a Direct vs Proxy/WARP side-by-side comparison.
func CompareTable(direct, proxy core.RunReport, warnings []string, useColor bool, activeConns int) string {
	p := palette{on: useColor}
	rows := core.DiffRuns(direct, proxy)
	var sb strings.Builder

	sb.WriteString(p.bold(p.cyan("╔══════════════════════════════════════════════════════════════════════════════╗")) + "\n")
	sb.WriteString(p.bold(p.cyan(fmt.Sprintf("║  VeloxUnlock v%-6s · by %-10s · Direct vs Proxy / WARP Diff          ║", direct.Version, core.Owner))) + "\n")
	sb.WriteString(p.bold(p.cyan("╚══════════════════════════════════════════════════════════════════════════════╝")) + "\n")
	fmt.Fprintf(&sb, "  Direct : %s (%s, %s)\n", p.bold(direct.IPInfo.ExitIP), fallback(direct.IPInfo.GeoCountry, fallback(direct.IPInfo.CFLoc, "?")), direct.IPInfo.IPType)
	fmt.Fprintf(&sb, "  Proxy  : %s (%s, %s)\n", p.bold(proxy.IPInfo.ExitIP), fallback(proxy.IPInfo.GeoCountry, fallback(proxy.IPInfo.CFLoc, "?")), proxy.IPInfo.IPType)
	for _, w := range warnings {
		fmt.Fprintf(&sb, "  %s\n", p.yellow("⚠ "+w))
	}

	fmt.Fprintf(&sb, "\n  %-24s %-18s %-18s Delta\n", "Platform", "Direct", "Proxy / WARP")
	sb.WriteString(p.dim("  "+strings.Repeat("─", 74)) + "\n")

	var gained, lost, shifted int
	var suggest []string
	for _, grp := range groupOrder {
		var groupRows []core.DiffRow
		for _, row := range rows {
			if row.Group == grp {
				groupRows = append(groupRows, row)
			}
		}
		if len(groupRows) == 0 {
			continue
		}
		var dItems, pItems []core.Result
		for _, row := range groupRows {
			if row.Direct != nil {
				dItems = append(dItems, *row.Direct)
			}
			if row.Proxy != nil {
				pItems = append(pItems, *row.Proxy)
			}
		}
		sb.WriteString("\n" + p.bold("▸ "+groupLabels[grp]) + " " +
			p.dim(fmt.Sprintf("(direct %s · proxy %s)", groupSubtotal(dItems), groupSubtotal(pItems))) + "\n")
		sort.SliceStable(groupRows, func(i, j int) bool {
			return subgroupOrder[subgroupOf(groupRows[i].ID)] < subgroupOrder[subgroupOf(groupRows[j].ID)]
		})
		sb.WriteString(p.dim("  "+strings.Repeat("─", 74)) + "\n")
		lastSub := "\x00"
		for _, row := range groupRows {
			if sub := subgroupOf(row.ID); sub != lastSub {
				lastSub = sub
				if sub != "" {
					sb.WriteString(p.subgroupHeader(sub))
				}
			}
			aTxt, bTxt := fmt.Sprintf("%-18s", "-"), fmt.Sprintf("%-18s", "-")
			if row.Direct != nil {
				_, sh, col := statusMeta(row.Direct.Status)
				reg := ""
				if row.Direct.Region != "" {
					reg = " [" + row.Direct.Region + "]"
				}
				aTxt = p.colorBy(col, fmt.Sprintf("%-18s", sh+reg))
			}
			if row.Proxy != nil {
				_, sh, col := statusMeta(row.Proxy.Status)
				reg := ""
				if row.Proxy.Region != "" {
					reg = " [" + row.Proxy.Region + "]"
				}
				bTxt = p.colorBy(col, fmt.Sprintf("%-18s", sh+reg))
			}
			delta := p.dim("=")
			switch row.Delta {
			case "↑":
				gained++
				delta = p.green("↑ GAINED")
				if len(suggest) < 6 {
					suggest = append(suggest, row.Name)
				}
			case "↓":
				lost++
				delta = p.red("↓ LOWER")
			case "⇄":
				shifted++
				delta = p.cyan("⇄ SHIFT")
			case "?":
				delta = p.gray("? ERROR")
			}
			fmt.Fprintf(&sb, "  %-24s %s %s %s\n", row.Name, aTxt, bTxt, delta)
		}
	}

	if len(suggest) > 0 {
		fmt.Fprintf(&sb, "\n  %s\n", p.cyan("• Recommended to route via Proxy/WARP: "+strings.Join(suggest, ", ")))
	}
	fmt.Fprintf(&sb, "\n  Summary: %s  │  %s  │  %s  │  complete=%v  │  active sockets %d\n",
		p.green(fmt.Sprintf("+%d gained", gained)),
		p.red(fmt.Sprintf("-%d degraded", lost)),
		p.cyan(fmt.Sprintf("⇄%d shifted", shifted)),
		direct.Complete && proxy.Complete,
		activeConns)
	return sb.String()
}

// Markdown formats a single run report as GitHub-flavored Markdown.
func Markdown(run core.RunReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## VeloxUnlock v%s (%s) — %s\n\n", run.Version, core.Owner, run.Label)
	fmt.Fprintf(&sb, "- **Exit IP**: `%s` (%s, %s)\n", run.IPInfo.ExitIP, run.IPInfo.IPType, fallback(run.IPInfo.GeoCountry, fallback(run.IPInfo.CFLoc, "?")))
	fmt.Fprintf(&sb, "- **ASN/Org**: %s\n", fallback(run.IPInfo.GeoOrg, "-"))
	fmt.Fprintf(&sb, "- **Complete**: `%v`  |  **TLS**: `%s`  |  **Elapsed**: %.2fs\n\n", run.Complete, run.Meta.TLSFingerprint, float64(run.Meta.ElapsedMs)/1000.0)
	sb.WriteString("| Group | Platform | Status | Region | IP | Confidence | Latency | Detail |\n")
	sb.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- |\n")
	for _, r := range run.Results {
		tag, _, _ := statusMeta(r.Status)
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %dms | %s |\n", r.Group, r.Name, tag, fallback(r.Region, "-"), fallback(r.IPVersion, "-"), r.Confidence, r.LatencyMs, r.Detail)
	}
	return sb.String()
}

// CompareMarkdown formats a comparison report as Markdown.
func CompareMarkdown(direct, proxy core.RunReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## VeloxUnlock v%s (%s) — Direct vs Proxy/WARP\n\n", direct.Version, core.Owner)
	sb.WriteString("| Platform | Direct | Proxy | Delta |\n| :--- | :--- | :--- | :--- |\n")
	for _, row := range core.DiffRuns(direct, proxy) {
		a, b := "-", "-"
		if row.Direct != nil {
			_, a, _ = statusMeta(row.Direct.Status)
		}
		if row.Proxy != nil {
			_, b, _ = statusMeta(row.Proxy.Status)
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", row.Name, a, b, row.Delta)
	}
	return sb.String()
}

// JSON formats any value as indented JSON.
func JSON(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fallback(v, f string) string {
	if v == "" {
		return f
	}
	return v
}
