package render

import (
	"os"
	"strings"
	"testing"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

func TestJSONGoldenSnapshot(t *testing.T) {
	globalScore := 100
	report := core.RunReport{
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

	got, err := JSON(report)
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
