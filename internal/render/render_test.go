package render

import (
	"os"
	"strings"
	"testing"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func sampleReport() core.RunReport {
	globalScore := 100
	return core.RunReport{
		SchemaVersion: core.SchemaVersion,
		Version:       "2.0.0",
		Owner:         core.Owner,
		Complete:      false,
		UntestedIDs:   []string{"dazn"},
		Label:         "Direct",
		IPInfo: core.IPInfo{
			ExitIP:     "198.51.100.1",
			ExitFamily: "v4",
			CFWarp:     "off",
			IPType:     "ISP / Residential-like",
		},
		Results: []core.Result{
			{
				ID: "netflix", Group: "global", Name: "Netflix",
				Status: core.StatusUnlocked, Region: "JP", IPVersion: "v4",
				Confidence: core.ConfidenceHigh, Detail: "Full catalog (dual-ID)",
				Evidence: "70143836=200(ok); 81280792=200(ok); 80018499=200(ok)", LatencyMs: 120,
			},
			{
				ID: "niconico", Group: "asia", SubGroup: "jp", Name: "NicoNico (JP)",
				Status: core.StatusReachable, IPVersion: "v4",
				Confidence: core.ConfidenceLow, Detail: "Reachable (playback unverified)",
				Evidence: "method=homepage/cf-trace; trace=JP; http=200", LatencyMs: 85,
			},
		},
		Analysis: core.Analysis{
			Counts:  core.Counts{Unlocked: 1, Reachable: 1},
			Scores:  core.Scores{Global: &globalScore, Consistency: 100},
			Regions: map[string]string{"Netflix": "JP"},
			Advice:  []string{"Clean egress"},
		},
		Meta: core.RunMeta{
			ProbeCount: 2, ElapsedMs: 210, Requests: 5, PeakConcurrency: 2,
			TLSFingerprint: "uTLS/Chrome131", Timestamp: "2026-12-25T00:00:00Z",
		},
	}
}

func TestJSONGoldenSnapshot(t *testing.T) {
	got, err := JSON(sampleReport())
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile("testdata/report.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(strings.ReplaceAll(string(wantBytes), "\r\n", "\n"))
	if strings.TrimSpace(got) != want {
		t.Fatalf("JSON golden snapshot mismatch:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}
}

func TestTableAndMarkdownRenderers(t *testing.T) {
	rep := sampleReport()
	rep.Proxy = "socks5h://alice:supersecret@127.0.0.1:40000"
	rep.Analysis.Warnings = []string{"Test warning"}

	tbl := Table(rep, true, true, false, 0)
	if !strings.Contains(tbl, "~ REACH") || !strings.Contains(tbl, "Untested probes") || strings.Contains(tbl, "supersecret") {
		t.Fatalf("unexpected table output:\n%s", tbl)
	}

	proxyRep := sampleReport()
	proxyRep.Results[0].Region = "US"
	proxyRep.Results[1].Status = core.StatusRegionBlock
	ct := CompareTable(rep, proxyRep, []string{"IP family mismatch"}, false, 0)
	if !strings.Contains(ct, "IP family mismatch") || !strings.Contains(ct, "SHIFT") || !strings.Contains(ct, "▸ Global Streaming") || !strings.Contains(ct, "▸ Asia-Pacific") || !strings.Contains(ct, "unlocked)") {
		t.Fatalf("unexpected compare table:\n%s", ct)
	}

	md := Markdown(rep)
	if !strings.Contains(md, "| Group | Platform |") || !strings.Contains(md, "~ REACH") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
	cmd := CompareMarkdown(rep, proxyRep)
	if !strings.Contains(cmd, "| Platform | Direct | Proxy | Delta |") {
		t.Fatalf("unexpected compare markdown:\n%s", cmd)
	}
}
