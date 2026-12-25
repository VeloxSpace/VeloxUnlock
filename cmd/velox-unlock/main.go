package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
	"github.com/VeloxSpace/VeloxUnlock/internal/providers"
	"github.com/VeloxSpace/VeloxUnlock/internal/render"
)

// defaultWatchdog scales by selected probe count so near-full combinations
// (e.g. ai,media,global) get the same headroom as "all".
func defaultWatchdog(probeCount int, compare bool) time.Duration {
	base := 45 * time.Second
	switch {
	case probeCount > 40:
		base = 90 * time.Second
	case probeCount > 16:
		base = 60 * time.Second
	}
	if compare {
		if probeCount > 16 {
			return 120 * time.Second
		}
		return 75 * time.Second
	}
	return base
}

// progressReporter prints [done/total] probe progress to stderr (never stdout,
// so --json stays pure). Safe for concurrent Direct+Proxy compare runs.
type progressReporter struct {
	mu      sync.Mutex
	w       io.Writer
	total   int
	done    int
	enabled bool
}

func (pr *progressReporter) report(label string) core.ProgressFunc {
	return func(_, _ int, p core.Probe) {
		if pr == nil || !pr.enabled {
			return
		}
		pr.mu.Lock()
		defer pr.mu.Unlock()
		pr.done++
		fmt.Fprintf(pr.w, "\r[VeloxUnlock] [%d/%d] %s: %s\x1b[K", pr.done, pr.total, label, p.Name)
		if pr.done >= pr.total {
			fmt.Fprintln(pr.w)
		}
	}
}

func parseFlags(args []string, stderr io.Writer) (core.Options, error) {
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

	fs := flag.NewFlagSet("velox-unlock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.Preset, "preset", "all", "Probe preset: all|quick|ai|media|global|asia|jp|tw|hk|kr|ip")
	fs.StringVar(&opts.Preset, "p", "all", "Alias for --preset")
	fs.StringVar(&regionAlt, "region", "", "Alias for --preset")
	fs.StringVar(&opts.Proxy, "proxy", "", "Proxy URL (prefer --proxy-file or VELOX_PROXY env when using passwords)")
	fs.StringVar(&proxyAlt, "x", "", "Alias for --proxy")
	fs.StringVar(&socksAlt, "socks5", "", "Alias for --proxy (remote DNS enabled by default)")
	fs.StringVar(&opts.ProxyFile, "proxy-file", "", "Read proxy URL from file (avoids exposing passwords in ps)")
	fs.BoolVar(&opts.AutoWarp, "warp", false, "Auto-discover local WARP / SOCKS5 proxy ports")
	fs.BoolVar(&opts.Compare, "compare", false, "Side-by-side Direct vs Proxy/WARP comparison")
	fs.BoolVar(&opts.SocksLocalDNS, "socks-local-dns", false, "Force local DNS lookup for SOCKS5")
	fs.StringVar(&opts.IPVersion, "ip-version", "auto", "IP version: auto|4|6")
	fs.StringVar(&ipAlt, "m", "", "Alias for --ip-version")
	fs.StringVar(&opts.SourceIP, "I", "", "Bind local source IP address")
	fs.IntVar(&timeoutSec, "timeout", 7, "Per-request hard timeout in seconds")
	fs.IntVar(&timeoutSec, "t", 7, "Alias for --timeout")
	fs.IntVar(&watchSec, "watchdog", 0, "Global hard watchdog timeout in seconds (default: scaled by probe count, 45-90; 120 compare)")
	fs.IntVar(&opts.Concurrency, "concurrency", 10, "Max simultaneous HTTP requests across entire run (1..24)")
	fs.IntVar(&opts.Concurrency, "c", 10, "Alias for --concurrency")
	fs.IntVar(&opts.Retries, "retries", 0, "Retries on transient timeout only (0..2)")
	fs.BoolVar(&opts.NoUTLS, "no-utls", false, "Use Go stdlib TLS instead of Chrome uTLS fingerprint")
	fs.BoolVar(&jsonOut, "json", false, "Output pure JSON to stdout (all logs/warnings go to stderr)")
	fs.BoolVar(&mdOut, "md", false, "Output Markdown report")
	fs.StringVar(&opts.Save, "save", "", "Save output to file")
	fs.BoolVar(&opts.NoColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&opts.Quiet, "quiet", false, "Suppress stderr status messages")
	fs.BoolVar(&opts.Quiet, "q", false, "Alias for --quiet")
	fs.BoolVar(&opts.Verbose, "verbose", false, "Show redacted evidence chain per probe")
	fs.BoolVar(&opts.ProbeOnly, "probe-only", false, "Run egress IP/WARP audit only")
	fs.BoolVar(&opts.ListProbes, "list", false, "List all available probes and exit")
	fs.BoolVar(&opts.ShowHelp, "help", false, "Show help and exit")
	fs.BoolVar(&opts.ShowHelp, "h", false, "Alias for --help")
	fs.BoolVar(&opts.ShowVersion, "version", false, "Show version and exit")
	fs.BoolVar(&opts.ShowVersion, "v", false, "Alias for --version")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "watchdog" {
			opts.WatchdogSet = true
		}
	})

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
	if opts.WatchdogSet {
		if watchSec < 1 {
			watchSec = 1
		} else if watchSec > 300 {
			watchSec = 300
		}
		opts.Watchdog = time.Duration(watchSec) * time.Second
	}
	// Non-explicit watchdog is resolved in run() from the selected probe count.
	opts.Format = "table"
	if jsonOut {
		opts.Format = "json"
	} else if mdOut {
		opts.Format = "md"
	}
	return opts, nil
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func executeRun(ctx context.Context, label string, proxyCfg *core.ProxyConfig, selected []core.Probe, limiter *core.Limiter, opts core.Options, progress *progressReporter) (core.RunReport, int) {
	start := time.Now()
	client := core.NewClient(proxyCfg, opts.IPVersion, opts.SourceIP, opts.Timeout, opts.Retries, !opts.NoUTLS)
	client.SetLimiter(limiter)
	defer client.Close()

	stopWatch := context.AfterFunc(ctx, func() { client.Close() })
	defer stopWatch()

	// Egress audit runs in parallel with probes (shared request limiter still
	// caps total concurrency); ipVersion backfill happens after both finish.
	type auditOut struct {
		info    core.IPInfo
		results []core.Result
	}
	auditCh := make(chan auditOut, 1)
	go func() {
		info, res := providers.AuditIP(ctx, client, opts.IPVersion)
		auditCh <- auditOut{info, res}
	}()
	probeResults, _, complete, untested := core.RunPoolWithProgress(ctx, selected, opts.Concurrency, client, progress.report(label))
	audit := <-auditCh
	info, ipResults := audit.info, audit.results

	allResults := make([]core.Result, 0, len(ipResults)+len(probeResults))
	allResults = append(allResults, ipResults...)
	allResults = append(allResults, probeResults...)

	// Backfill inferred IP family on proxy-mode probes where TCP terminates at the proxy.
	core.BackfillIPVersion(allResults, info.ExitFamily)
	playCountry := info.GeoCountry
	if playCountry == "" {
		playCountry = info.CFLoc
	}
	core.BackfillPlayRegion(allResults, playCountry)
	core.BackfillSpotifyRegion(allResults, playCountry)

	// Redact evidence defensively.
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
			PeakConcurrency: limiter.Peak(),
			TLSFingerprint:  client.TLSMode(),
			Timestamp:       time.Now().UTC().Format(time.RFC3339),
		},
	}
	client.Close()
	return report, client.ActiveConns()
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return 2
	}
	if opts.ShowHelp {
		fmt.Fprintf(stdout, "VeloxUnlock v%s — by %s (%s)\n", core.Version, core.Owner, core.RepoURL)
		fmt.Fprintln(stdout, "Go edition with Chrome 131 uTLS, request-level concurrency limit, native SOCKS5h/WARP, and AGPL-3.0.")
		fmt.Fprintf(stdout, "Valid presets: %s\n", strings.Join(providers.ValidPresets, ", "))
		return 0
	}
	if opts.ShowVersion {
		fmt.Fprintf(stdout, "VeloxUnlock v%s by %s\n", core.Version, core.Owner)
		return 0
	}
	if opts.ListProbes {
		for _, p := range providers.AllProbes() {
			fmt.Fprintf(stdout, "%-7s %-18s %s\n", p.Group, p.ID, p.Name)
		}
		return 0
	}
	if opts.IPVersion != "auto" && opts.IPVersion != "4" && opts.IPVersion != "6" {
		fmt.Fprintf(stderr, "Invalid IP version %q (expected auto, 4, or 6)\n", opts.IPVersion)
		return 2
	}

	selected, err := providers.SelectProbes(opts.Preset)
	if err != nil {
		fmt.Fprintf(stderr, "Preset error: %v\n", err)
		return 2
	}
	if !opts.WatchdogSet {
		opts.Watchdog = defaultWatchdog(len(selected), opts.Compare)
	}

	proxyCfg, inlineCredWarn, err := core.LoadProxyConfig(opts.Proxy, opts.ProxyFile, opts.SocksLocalDNS)
	if err != nil {
		fmt.Fprintf(stderr, "Proxy error: %s\n", core.Redact(err.Error()))
		return 2
	}
	if inlineCredWarn && !opts.Quiet {
		fmt.Fprintln(stderr, "[VeloxUnlock] Warning: inline proxy credentials in CLI flags may be visible in ps. Prefer --proxy-file or VELOX_PROXY/VELOX_PROXY_USER/VELOX_PROXY_PASS.")
	}

	// Signal handling first: Ctrl+C during WARP discovery exits 130, and
	// discovery runs on its own timeout so it never eats watchdog time.
	var interrupted atomic.Bool
	var cancelMu sync.Mutex
	var activeCancel context.CancelFunc
	setCancel := func(c context.CancelFunc) {
		cancelMu.Lock()
		activeCancel = c
		cancelMu.Unlock()
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneSig := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(doneSig)
	}()
	go func() {
		select {
		case sig := <-sigCh:
			interrupted.Store(true)
			cancelMu.Lock()
			if activeCancel != nil {
				activeCancel()
			}
			cancelMu.Unlock()
			if !opts.Quiet {
				fmt.Fprintf(stderr, "\n[VeloxUnlock] Caught %s; finishing partial report (press Ctrl+C again to force quit).\n", sig)
			}
			select {
			case <-sigCh:
				os.Exit(130)
			case <-doneSig:
			}
		case <-doneSig:
		}
	}()

	if proxyCfg == nil && (opts.AutoWarp || opts.Compare) {
		if !opts.Quiet {
			fmt.Fprintln(stderr, "[VeloxUnlock] Auto-discovering local WARP / SOCKS5 proxy...")
		}
		discCtx, discCancel := context.WithTimeout(context.Background(), 25*time.Second)
		setCancel(discCancel)
		found := core.DiscoverWarpProxy(discCtx, opts.Timeout, !opts.NoUTLS)
		discCancel()
		if interrupted.Load() {
			return 130
		}
		if found == nil {
			fmt.Fprintln(stderr, "No reachable local WARP/SOCKS5 proxy found (40000/10808/10809/7890/1080/2080). Use --socks5, --proxy-file, or VELOX_PROXY.")
			return 2
		}
		proxyCfg = found.Proxy
		if !opts.Quiet {
			mode := "SOCKS5"
			if found.IsWarp {
				mode = "WARP=" + found.WarpMode
			}
			fmt.Fprintf(stderr, "[VeloxUnlock] Connected to %s (egress %s, %s, %s)\n", proxyCfg.SafeDisplayProxy(), found.ExitIP, mode, found.Loc)
		}
	}

	// Watchdog starts only now, after discovery.
	ctx, cancel := context.WithTimeout(context.Background(), opts.Watchdog)
	defer cancel()
	setCancel(cancel)

	progress := &progressReporter{w: stderr, enabled: !opts.Quiet && len(selected) > 0}
	progress.total = len(selected)
	if opts.Compare {
		progress.total *= 2
	}

	// Shared request-level limiter guarantees Direct + Proxy combined requests <= --concurrency.
	limiter := core.NewLimiter(opts.Concurrency)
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
		go func() {
			defer wg.Done()
			directReport, activeD = executeRun(ctx, "Direct", nil, selected, limiter, opts, progress)
		}()
		go func() {
			defer wg.Done()
			proxyReport, activeP = executeRun(ctx, "Proxy / WARP", proxyCfg, selected, limiter, opts, progress)
		}()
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
				fmt.Fprintln(stderr, "[VeloxUnlock] Warning:", w)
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
		report, active := executeRun(ctx, label, proxyCfg, selected, limiter, opts, progress)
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
		fmt.Fprintf(stderr, "[VeloxUnlock] Render error: %s\n", core.Redact(err.Error()))
		return 1
	}
	fmt.Fprintln(stdout, strings.TrimRight(output, "\n"))
	if opts.Save != "" {
		if wErr := os.WriteFile(opts.Save, []byte(output+"\n"), 0o600); wErr != nil {
			fmt.Fprintf(stderr, "[VeloxUnlock] Failed to save %s: %v\n", opts.Save, wErr)
			return 1
		}
	}
	if interrupted.Load() {
		return 130
	}
	if ctx.Err() == context.DeadlineExceeded {
		return 3
	}
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
