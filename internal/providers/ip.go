package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VeloxSpace/VeloxUnlock/internal/core"
)

var reDatacenterOrg = regexp.MustCompile(`(?i)amazon|aws|google|gcp|microsoft|azure|oracle|digitalocean|linode|akamai|vultr|hetzner|ovh|contabo|choopa|racknerd|bandwagon|it7|cloudflare|fastly|hosting|server|cloud|datacenter|vps`)

// AuditIP gathers Cloudflare trace, GeoIP/ASN, and dual-stack IPv4/IPv6 in parallel.
func AuditIP(ctx context.Context, client *core.Client, ipVersion string) (core.IPInfo, []core.Result) {
	var (
		wg       sync.WaitGroup
		cfResp   *core.Response
		cfErr    error
		geoResp  *core.Response
		ip4, ip6 string
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		cfResp, cfErr = client.Do(ctx, "https://www.cloudflare.com/cdn-cgi/trace", core.RequestOptions{Timeout: 4 * time.Second, Retries: core.IntPtr(0)})
	}()
	go func() {
		defer wg.Done()
		geoResp, _ = client.Do(ctx, "https://ipinfo.io/json", core.RequestOptions{
			Headers: map[string]string{"Accept": "application/json"},
			Timeout: 4 * time.Second,
			Retries: core.IntPtr(0),
		})
	}()

	if ipVersion != "6" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := client.Do(ctx, "https://api4.ipify.org?format=text", core.RequestOptions{Timeout: 4 * time.Second, Retries: core.IntPtr(0)}); err == nil && r.Status == 200 {
				if ip := net.ParseIP(strings.TrimSpace(r.Body)); ip != nil && ip.To4() != nil {
					ip4 = ip.String()
				}
			}
		}()
	}
	if ipVersion != "4" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := client.Do(ctx, "https://api6.ipify.org?format=text", core.RequestOptions{Timeout: 4 * time.Second, Retries: core.IntPtr(0)}); err == nil && r.Status == 200 {
				if ip := net.ParseIP(strings.TrimSpace(r.Body)); ip != nil && ip.To4() == nil {
					ip6 = ip.String()
				}
			}
		}()
	}
	wg.Wait()

	var trace map[string]string
	var cfLat int64
	if cfErr == nil && cfResp != nil && cfResp.Status == 200 {
		trace = core.ParseTrace(cfResp.Body)
		cfLat = cfResp.LatencyMs
	}

	var geo struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if geoResp != nil && geoResp.Status == 200 {
		_ = json.Unmarshal([]byte(geoResp.Body), &geo)
	}

	exitIP := geo.IP
	if exitIP == "" {
		exitIP = trace["ip"]
	}
	if exitIP == "" {
		exitIP = ip4
	}
	if exitIP == "" {
		exitIP = ip6
	}
	if exitIP == "" {
		exitIP = "unknown"
	}
	exitFamily := ""
	if ip := net.ParseIP(exitIP); ip != nil {
		if ip.To4() != nil {
			exitFamily = "v4"
		} else {
			exitFamily = "v6"
		}
	} else if cfResp != nil {
		exitFamily = cfResp.IPVersion
	}

	warp := trace["warp"]
	if warp == "" {
		warp = "off"
	}
	ipType := "Unknown"
	switch {
	case strings.Contains(strings.ToLower(geo.Org), "cloudflare") || warp != "off":
		ipType = fmt.Sprintf("WARP (%s)", warp)
	case reDatacenterOrg.MatchString(geo.Org):
		ipType = "Datacenter / IDC"
	case geo.Org != "":
		ipType = "ISP / Residential-like"
	}

	info := core.IPInfo{
		ExitIP:     exitIP,
		ExitFamily: exitFamily,
		IPv4:       ip4,
		IPv6:       ip6,
		CFLoc:      core.NormalizeRegion(trace["loc"]),
		CFColo:     trace["colo"],
		CFWarp:     warp,
		CFTLS:      trace["tls"],
		GeoCountry: core.NormalizeRegion(geo.Country),
		GeoCity:    geo.City,
		GeoOrg:     geo.Org,
		IPType:     ipType,
	}

	warpRes := core.Result{
		ID: "cf-warp", Group: "ip", Name: "Cloudflare WARP",
		Region: info.CFLoc, IPVersion: exitFamily, LatencyMs: cfLat,
		Evidence: fmt.Sprintf("ip=%s; warp=%s; colo=%s; tls=%s", trace["ip"], warp, info.CFColo, info.CFTLS),
	}
	switch {
	case warp == "plus":
		warpRes.Status = core.StatusUnlocked
		warpRes.Confidence = core.ConfidenceHigh
		warpRes.Detail = fmt.Sprintf("WARP+ active (Colo: %s)", nonEmpty(info.CFColo, "?"))
	case warp == "on":
		warpRes.Status = core.StatusUnlocked
		warpRes.Confidence = core.ConfidenceHigh
		warpRes.Detail = fmt.Sprintf("WARP active (Colo: %s)", nonEmpty(info.CFColo, "?"))
	case trace["ip"] != "":
		warpRes.Status = core.StatusPartial
		warpRes.Confidence = core.ConfidenceHigh
		warpRes.Detail = fmt.Sprintf("Direct / no WARP (Colo: %s)", nonEmpty(info.CFColo, "?"))
	default:
		warpRes.Status = core.StatusError
		warpRes.Confidence = core.ConfidenceLow
		warpRes.Detail = "Cloudflare unreachable"
	}

	return info, []core.Result{warpRes}
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
