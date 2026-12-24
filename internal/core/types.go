package core

import "time"

// Version is overridden at release build time via -ldflags "-X github.com/VeloxSpace/VeloxUnlock/internal/core.Version=x.y.z".
var Version = "2.0.3"

const (
	SchemaVersion = "1.0"
	Owner         = "VeloxSpace"
	RepoURL       = "https://github.com/VeloxSpace/VeloxUnlock"

	MaxBodyBytes         = 512 * 1024  // 512 KB cap prevents CPU/RAM spikes on huge pages
	MaxDecompressedBytes = 1024 * 1024 // 1 MB gzip decompression cap (zip-bomb guard)
	MaxRedirects         = 5

	// DefaultUA matches utls.HelloChrome_131 TLS fingerprint to avoid UA/JA3 mismatch.
	DefaultUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	DefaultIOSUA = "ChatGPT/1.2025.120 (iOS 18.4; iPhone16,2; build 100420)"
)

// Status represents a 7-state verdict distinguishing verified unlocks from basic reachability.
type Status string

const (
	StatusUnlocked    Status = "UNLOCKED"     // Verified unlock via API, dual-ID, or multi-channel checks
	StatusPartial     Status = "PARTIAL"      // Partial access (e.g., Originals only, Web-only, or API-only)
	StatusReachable   Status = "REACHABLE"    // Homepage/CF-trace reachable ONLY; playback/geo entitlement unverified (excluded from unlock totals & scores)
	StatusChallenge   Status = "CHALLENGE"    // Cloudflare Turnstile, JS challenge, captcha, or HTTP 429
	StatusRegionBlock Status = "REGION_BLOCK" // Confirmed unsupported region / geo-restriction
	StatusIPBlocked   Status = "IP_BLOCKED"   // IP flagged / WAF 403 / VPN or datacenter block
	StatusError       Status = "ERROR"        // Network error, timeout, or invalid/changed public client token
)

// Confidence indicates verdict signal reliability.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Result holds the structured outcome of a single probe.
type Result struct {
	ID         string     `json:"id"`
	Group      string     `json:"group"`
	SubGroup   string     `json:"subGroup,omitempty"`
	Name       string     `json:"name"`
	Status     Status     `json:"status"`
	Region     string     `json:"region,omitempty"`
	IPVersion  string     `json:"ipVersion,omitempty"` // Actual egress IP family observed: "v4", "v6", or ""
	Confidence Confidence `json:"confidence"`
	Detail     string     `json:"detail"`
	Evidence   string     `json:"evidence,omitempty"`
	LatencyMs  int64      `json:"latencyMs"`
}

// IPInfo summarizes egress IP, dual-stack, WARP, and ASN classification.
type IPInfo struct {
	ExitIP     string `json:"exitIp"`
	ExitFamily string `json:"exitFamily,omitempty"` // "v4" | "v6" | ""
	IPv4       string `json:"ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	CFLoc      string `json:"cfLoc,omitempty"`
	CFColo     string `json:"cfColo,omitempty"`
	CFWarp     string `json:"cfWarp"`
	CFTLS      string `json:"cfTls,omitempty"`
	GeoCountry string `json:"geoCountry,omitempty"`
	GeoCity    string `json:"geoCity,omitempty"`
	GeoOrg     string `json:"geoOrg,omitempty"`
	IPType     string `json:"ipType"`
}

// Scores summarizes 0-100 health across categories (excluding REACHABLE probes).
type Scores struct {
	AI          *int `json:"ai"`
	Global      *int `json:"global"`
	Asia        *int `json:"asia"`
	Consistency int  `json:"consistency"`
}

// Counts summarizes verified outcomes excluding REACHABLE basic probes.
type Counts struct {
	Unlocked    int `json:"unlocked"`
	Partial     int `json:"partial"`
	Reachable   int `json:"reachable"`
	Challenge   int `json:"challenge"`
	RegionBlock int `json:"regionBlock"`
	IPBlocked   int `json:"ipBlocked"`
	Error       int `json:"error"`
}

// Analysis holds consistency audit, warnings, and routing advice.
type Analysis struct {
	Counts   Counts            `json:"counts"`
	Scores   Scores            `json:"scores"`
	Regions  map[string]string `json:"regions"`
	Warnings []string          `json:"warnings"`
	Advice   []string          `json:"advice"`
}

// RunMeta records performance and zero-residual telemetry.
type RunMeta struct {
	ProbeCount      int    `json:"probeCount"`
	ElapsedMs       int64  `json:"elapsedMs"`
	Requests        int64  `json:"requests"`
	PeakConcurrency int64  `json:"peakConcurrency"`
	TLSFingerprint  string `json:"tlsFingerprint"`
	Timestamp       string `json:"timestamp"`
}

// RunReport is the complete report for a single egress run.
type RunReport struct {
	SchemaVersion string   `json:"schemaVersion"`
	Version       string   `json:"version"`
	Owner         string   `json:"owner"`
	Complete      bool     `json:"complete"`
	UntestedIDs   []string `json:"untestedIds,omitempty"`
	Label         string   `json:"label"`
	Proxy         string   `json:"proxy,omitempty"` // Redacted (no credentials)
	IPInfo        IPInfo   `json:"ipInfo"`
	Results       []Result `json:"results"`
	Analysis      Analysis `json:"analysis"`
	Meta          RunMeta  `json:"meta"`
}

// DiffRow represents one platform in Direct vs Proxy/WARP comparison mode.
type DiffRow struct {
	ID     string  `json:"id"`
	Group  string  `json:"group"`
	Name   string  `json:"name"`
	Direct *Result `json:"direct,omitempty"`
	Proxy  *Result `json:"proxy,omitempty"`
	Delta  string  `json:"delta"` // "=" | "↑" | "↓" | "⇄" | "?" (either side ERROR)
}

// CompareReport is the top-level JSON structure for --compare mode.
type CompareReport struct {
	SchemaVersion string    `json:"schemaVersion"`
	Version       string    `json:"version"`
	Owner         string    `json:"owner"`
	Mode          string    `json:"mode"`
	Complete      bool      `json:"complete"`
	UntestedIDs   []string  `json:"untestedIds,omitempty"`
	Warnings      []string  `json:"warnings,omitempty"`
	Direct        RunReport `json:"direct"`
	Proxy         RunReport `json:"proxy"`
	Diff          []DiffRow `json:"diff"`
}

// Options configures a VeloxUnlock execution.
type Options struct {
	Preset        string
	Proxy         string
	ProxyFile     string
	AutoWarp      bool
	Compare       bool
	SocksLocalDNS bool
	IPVersion     string // auto | 4 | 6
	SourceIP      string
	Timeout       time.Duration
	Watchdog      time.Duration
	Concurrency   int
	Retries       int
	NoUTLS        bool
	Format        string // table | json | md
	Save          string
	NoColor       bool
	Quiet         bool
	Verbose       bool
	ProbeOnly     bool
	ListProbes    bool
	// WatchdogSet indicates whether the user explicitly passed --watchdog (otherwise preset-scaled default applies).
	WatchdogSet bool
	ShowHelp    bool
	ShowVersion bool
}
