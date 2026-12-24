package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
	"github.com/VeloxSpace/VeloxUnlock/internal/providers"
	"github.com/VeloxSpace/VeloxUnlock/internal/render"
)

func parseFlags() core.Options {
	var (
		opts       core.Options
		timeoutSec int
		watchSec   int
		jsonOut    bool
		mdOut      bool
		proxyAlt   string
		socksAlt   string
		regionAlt  string
		ipAlt      string
	)

	flag.StringVar(&opts.Preset, "preset", "all", "Probe preset: all|quick|ai|media|global|asia|jp|tw|hk|kr|ip")
	flag.StringVar(&opts.Preset, "p", "all", "Alias for --preset")
	flag.StringVar(&regionAlt, "region", "", "Alias for --preset")
	flag.StringVar(&opts.Proxy, "proxy", "", "Proxy URL (prefer --proxy-file or VELOX_PROXY env when using passwords)")
	flag.StringVar(&proxyAlt, "x", "", "Alias for --proxy")
	flag.StringVar(&socksAlt, "socks5", "", "Alias for --proxy (remote DNS enabled by default)")
	flag.StringVar(&opts.ProxyFile, "proxy-file", "", "Read proxy URL from file (avoids exposing passwords in ps)")
	flag.BoolVar(&opts.AutoWarp, "warp", false, "Auto-discover local WARP / SOCKS5 proxy ports")
	flag.BoolVar(&opts.Compare, "compare", false, "Side-by-side Direct vs Proxy/WARP comparison")
	flag.BoolVar(&opts.SocksLocalDNS, "socks-local-dns", false, "Force local DNS lookup for SOCKS5")
	flag.StringVar(&opts.IPVersion, "ip-version", "auto", "IP version: auto|4|6")
	flag.StringVar(&ipAlt, "m", "", "Alias for --ip-version")
	flag.StringVar(&opts.SourceIP, "I", "", "Bind local source IP address")
	flag.IntVar(&timeoutSec, "timeout", 7, "Per-request hard timeout in seconds")
	flag.IntVar(&timeoutSec, "t", 7, "Alias for --timeout")
	flag.IntVar(&watchSec, "watchdog", 45, "Global hard watchdog timeout in seconds")
	flag.IntVar(&opts.Concurrency, "concurrency", 10, "Max concurrent probes (1..24)")
	flag.IntVar(&opts.Concurrency, "c", 10, "Alias for --concurrency")
	flag.IntVar(&opts.Retries, "retries", 1, "Retries on transient timeout only (0..2)")
	flag.BoolVar(&opts.NoUTLS, "no-utls", false, "Use Go stdlib TLS instead of Chrome uTLS fingerprint")
	flag.BoolVar(&jsonOut, "json", false, "Output pure JSON to stdout (all logs/warnings go to stderr)")
	flag.BoolVar(&mdOut, "md", false, "Output Markdown report")
	flag.StringVar(&opts.Save, "save", "", "Save output to file")
	flag.BoolVar(&opts.NoColor, "no-color", false, "Disable ANSI colors")
	flag.BoolVar(&opts.Quiet, "quiet", false, "Suppress stderr status messages")
	flag.BoolVar(&opts.Quiet, "q", false, "Alias for --quiet")
	flag.BoolVar(&opts.Verbose, "verbose", false, "Show redacted evidence chain per probe")
	flag.BoolVar(&opts.ProbeOnly, "probe-only", false, "Run egress IP/WARP audit only")
	flag.BoolVar(&opts.ListProbes, "list", false, "List all available probes and exit")
	flag.BoolVar(&opts.ShowHelp, "help", false, "Show help and exit")
	flag.BoolVar(&opts.ShowHelp, "h", false, "Alias for --help")
	flag.BoolVar(&opts.ShowVersion, "version", false, "Show version and exit")
	flag.BoolVar(&opts.ShowVersion, "v", false, "Alias for --version")
	flag.Parse()

	if regionAlt != "" {
		opts.Preset = regionAlt
	}
	if opts.Proxy == "" && proxyAlt != "" {
		opts.Proxy = proxyAlt
	}
	if opts.Proxy == "" && socksAlt != "" {
		opts.Proxy = socksAlt
	}
	if ipAlt != "" {
		opts.IPVersion = ipAlt
	}
	if opts.ProbeOnly {
		opts.Preset = "ip"
	}
	if timeoutSec < 1 {
		timeoutSec = 1
	} else if timeoutSec > 30 {
		timeoutSec = 30
	}
	if watchSec < 5 {
		watchSec = 5
	} else if watchSec > 180 {
		watchSec = 180
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 1
	} else if opts.Concurrency > 24 {
		opts.Concurrency = 24
	}
	if opts.Retries < 0 {
		opts.Retries = 0
	} else if opts.Retries > 2 {
		opts.Retries = 2
	}
	opts.Timeout = time.Duration(timeoutSec) * time.Second
	opts.Watchdog = time.Duration(watchSec) * time.Second
	opts.Format = "table"
	if jsonOut {
		opts.Format = "json"
	} else if mdOut {
		opts.Format = "md"
	}
	return opts
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func executeRun(ctx context.Context, label string, proxyCfg *core.ProxyConfig, opts core.Options) (core.RunReport, int) {
	start := time.Now()
	client := core.NewClient(proxyCfg, opts.IPVersion, opts.SourceIP, opts.Timeout, opts.Retries, !opts.NoUTLS)
	defer client.Close()

	stopWatch := context.AfterFunc(ctx, func() { client.Close() })
	defer stopWatch()

	info, ipResults := providers.AuditIP(ctx, client, opts.IPVersion)
	selected := providers.SelectProbes(opts.Preset)
	probeResults, peak, complete, untested := core.RunPool(ctx, selected, opts.Concurrency, client)

	allResults := make([]core.Result, 0, len(ipResults)+len(probeResults))
	allResults = append(allResults, ipResults...)
	allResults = append(allResults, probeResults...)

	// Redact evidence defensively even though individual probes avoid embedding secrets.
	for i := range allResults {
		allResults[i].Evidence = core.Redact(allResults[i].Evidence)
	}

	report := core.RunReport{
		SchemaVersion: core.SchemaVersion,
		Version:       core.Version,
		Owner:         core.Owner,
		Complete:      complete && ctx.Err() == nil,
		UntestedIDs:   untested,
		Label:         label,
		Proxy:         proxyCfg.SafeDisplayProxy(),
		IPInfo:        info,
		Results:       allResults,
		Analysis:      core.Analyze(info, allResults),
		Meta: core.RunMeta{
			ProbeCount:      len(allResults),
			ElapsedMs:       time.Since(start).Milliseconds(),
			Requests:        client.RequestCount(),
			PeakConcurrency: peak,
			TLSFingerprint:  client.TLSMode(),
			Timestamp:       time.Now().UTC().Format(time.RFC3339),
		},
	}
	client.Close()
	return report, client.ActiveConns()
}

func main() {
	opts := parseFlags()
	if opts.ShowHelp {
		fmt.Printf("VeloxUnlock v%s — by %s (%s)\n", core.Version, core.Owner, core.RepoURL)
		fmt.Println("Go edition with Chrome uTLS (131), native SOCKS5h/WARP, zero residue, and AGPL-3.0 license.")
		fmt.Println()
		flag.PrintDefaults()
		return
	}
	if opts.ShowVersion {
		fmt.Printf("VeloxUnlock v%s by %s\n", core.Version, core.Owner)
		return
	}
	if opts.ListProbes {
		for _, p := range providers.AllProbes() {
			fmt.Printf("%-7s %-18s %s\n", p.Group, p.ID, p.Name)
		}
		return
	}
	if opts.IPVersion != "auto" && opts.IPVersion != "4" && opts.IPVersion != "6" {
		fmt.Fprintf(os.Stderr, "Invalid IP version %q (expected auto, 4, or 6)\n", opts.IPVersion)
		os.Exit(2)
	}

	proxyCfg, inlineCredWarn, err := core.LoadProxyConfig(opts.Proxy, opts.ProxyFile, opts.SocksLocalDNS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Proxy error: %s\n", core.Redact(err.Error()))
		os.Exit(2)
	}
	if inlineCredWarn && !opts.Quiet {
		fmt.Fprintln(os.Stderr, "[VeloxUnlock] Warning: inline proxy credentials in CLI flags may be visible in ps. Prefer --proxy-file or VELOX_PROXY/VELOX_PROXY_USER/VELOX_PROXY_PASS.")
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.Watchdog)
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-sigCh:
			cancel()
			if !opts.Quiet {
				fmt.Fprintf(os.Stderr, "\n[VeloxUnlock] Caught %s; cleaning up sockets and exiting.\n", sig)
			}
			os.Exit(130)
		case <-ctx.Done():
		}
	}()
	defer signal.Stop(sigCh)

	if proxyCfg == nil && (opts.AutoWarp || opts.Compare) {
		if !opts.Quiet && opts.Format == "table" {
			fmt.Fprintln(os.Stderr, "[VeloxUnlock] Auto-discovering local WARP / SOCKS5 proxy...")
		}
		found := core.DiscoverWarpProxy(ctx, opts.Timeout, !opts.NoUTLS)
		if found == nil {
			fmt.Fprintln(os.Stderr, "No reachable local WARP/SOCKS5 proxy found (40000/10808/10809/7890/1080/2080). Use --socks5, --proxy-file, or VELOX_PROXY.")
			os.Exit(2)
		}
		proxyCfg = found.Proxy
		if !opts.Quiet && opts.Format == "table" {
			mode := "SOCKS5"
			if found.IsWarp {
				mode = "WARP=" + found.WarpMode
			}
			fmt.Fprintf(os.Stderr, "[VeloxUnlock] Connected to %s (egress %s, %s, %s)\n", proxyCfg.SafeDisplayProxy(), found.ExitIP, mode, found.Loc)
		}
	}

	useColor := !opts.NoColor && isTTY()
	var output string
	exitCode := 0

	if opts.Compare {
		var (
			wg               sync.WaitGroup
			directReport     core.RunReport
			proxyReport      core.RunReport
			activeD, activeP int
		)
		wg.Add(2)
		go func() { defer wg.Done(); directReport, activeD = executeRun(ctx, "Direct", nil, opts) }()
		go func() { defer wg.Done(); proxyReport, activeP = executeRun(ctx, "Proxy / WARP", proxyCfg, opts) }()
		wg.Wait()

		var warnings []string
		if directReport.IPInfo.ExitIP != "unknown" && directReport.IPInfo.ExitIP == proxyReport.IPInfo.ExitIP {
			warnings = append(warnings, "Fake-proxy warning: proxy egress IP matches direct egress IP!")
		}
		if fw := core.CompareFamilyWarning(directReport.IPInfo, proxyReport.IPInfo); fw != "" {
			warnings = append(warnings, fw)
		}
		if opts.Format == "json" {
			for _, w := range warnings {
				fmt.Fprintln(os.Stderr, "[VeloxUnlock] Warning:", w)
			}
		}

		complete := directReport.Complete && proxyReport.Complete
		var untested []string
		untested = append(untested, directReport.UntestedIDs...)
		untested = append(untested, proxyReport.UntestedIDs...)
		if !complete {
			exitCode = 3
		}

		switch opts.Format {
		case "json":
			output, err = render.JSON(core.CompareReport{
				SchemaVersion: core.SchemaVersion,
				Version:       core.Version,
				Owner:         core.Owner,
				Mode:          "compare",
				Complete:      complete,
				UntestedIDs:   untested,
				Warnings:      warnings,
				Direct:        directReport,
				Proxy:         proxyReport,
				Diff:          core.DiffRuns(directReport, proxyReport),
			})
		case "md":
			output = render.CompareMarkdown(directReport, proxyReport)
		default:
			output = render.CompareTable(directReport, proxyReport, warnings, useColor, activeD+activeP)
		}
	} else {
		label := "Direct"
		if proxyCfg != nil {
			label = fmt.Sprintf("Proxy (%s:%d)", proxyCfg.Host, proxyCfg.Port)
		}
		report, active := executeRun(ctx, label, proxyCfg, opts)
		if !report.Complete {
			exitCode = 3
		}
		switch opts.Format {
		case "json":
			output, err = render.JSON(report)
		case "md":
			output = render.Markdown(report)
		default:
			output = render.Table(report, useColor, opts.Verbose, opts.SocksLocalDNS, active)
		}
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "[VeloxUnlock] Render error: %s\n", core.Redact(err.Error()))
		os.Exit(1)
	}
	fmt.Println(strings.TrimRight(output, "\n"))
	if opts.Save != "" {
		if wErr := os.WriteFile(opts.Save, []byte(output+"\n"), 0o644); wErr != nil {
			fmt.Fprintf(os.Stderr, "[VeloxUnlock] Failed to save %s: %v\n", opts.Save, wErr)
			os.Exit(1)
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		os.Exit(3)
	}
	os.Exit(exitCode)
}
