package core

import (
	"context"
	"fmt"
	"net"
	"time"
)

// CommonWarpPorts lists standard local ports used by Cloudflare WARP, wireproxy, sing-box, Xray, and Clash.
var CommonWarpPorts = []int{40000, 10808, 10809, 7890, 1080, 2080}

// WarpDiscovery reports an auto-discovered local WARP/SOCKS5 proxy.
type WarpDiscovery struct {
	Proxy    *ProxyConfig
	IsWarp   bool
	WarpMode string
	ExitIP   string
	Loc      string
	Colo     string
}

// DiscoverWarpProxy scans common local ports and verifies egress via Cloudflare trace.
func DiscoverWarpProxy(ctx context.Context, timeout time.Duration, useUTLS bool) *WarpDiscovery {
	for _, port := range CommonWarpPorts {
		if ctx.Err() != nil {
			return nil
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err != nil {
			continue
		}
		_ = conn.Close()

		raw := fmt.Sprintf("socks5h://%s", addr)
		cfg, err := ParseProxyURL(raw, false)
		if err != nil {
			continue
		}
		probeTimeout := min(timeout, 3*time.Second)
		client := NewClient(cfg, "auto", "", probeTimeout, 0, useUTLS)
		resp, err := client.Get(ctx, "https://www.cloudflare.com/cdn-cgi/trace")
		client.Close()
		if err != nil || resp.Status != 200 {
			continue
		}
		tr := ParseTrace(resp.Body)
		if tr["ip"] != "" {
			wm := tr["warp"]
			if wm == "" {
				wm = "off"
			}
			return &WarpDiscovery{
				Proxy:    cfg,
				IsWarp:   wm == "on" || wm == "plus",
				WarpMode: wm,
				ExitIP:   tr["ip"],
				Loc:      tr["loc"],
				Colo:     tr["colo"],
			}
		}
	}
	return nil
}
