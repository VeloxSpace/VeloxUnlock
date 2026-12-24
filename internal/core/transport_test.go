package core

import (
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseProxyURLRemoteDNS(t *testing.T) {
	p, err := ParseProxyURL("socks5://u%401:p%3A2@[::1]:40000", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !p.RemoteDNS || p.Protocol != "socks5h" || p.Host != "::1" || p.Port != 40000 || p.Username != "u@1" || p.Password != "p:2" {
		t.Fatalf("unexpected proxy config: %+v", p)
	}
	if _, err := ParseProxyURL("ftp://127.0.0.1:21", false); err == nil {
		t.Fatal("expected error for unsupported protocol")
	}
}

func TestDetectCloudflareChallenge(t *testing.T) {
	if r := DetectCloudflareChallenge(&Response{Status: 200, Body: "<html>OK</html>", Headers: http.Header{}}); r != "" {
		t.Fatalf("unexpected false positive: %s", r)
	}
	h := http.Header{}
	h.Set("cf-mitigated", "challenge")
	if r := DetectCloudflareChallenge(&Response{Status: 403, Headers: h}); r == "" {
		t.Fatal("expected challenge detection via cf-mitigated header")
	}
	if r := DetectCloudflareChallenge(&Response{Status: 200, Headers: http.Header{}, Body: "<title>Just a moment...</title>_cf_chl_opt"}); !strings.Contains(r, "Turnstile") {
		t.Fatalf("expected Turnstile detection, got %q", r)
	}
}

func TestSOCKS5hRemoteDNSAndAuthAndGzip(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("ip=198.51.100.88\nloc=US\nwarp=plus\ncolo=LAX\n"))
		_ = gz.Close()
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		gotAtyp   byte
		gotDomain string
		gotAuthOK bool
	)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		hdr := make([]byte, 2)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x02}) // require user/pass auth

		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(conn, authHdr); err != nil {
			return
		}
		u := make([]byte, authHdr[1])
		_, _ = io.ReadFull(conn, u)
		pl := make([]byte, 1)
		_, _ = io.ReadFull(conn, pl)
		pw := make([]byte, pl[0])
		_, _ = io.ReadFull(conn, pw)
		gotAuthOK = string(u) == "velox" && string(pw) == "secret!"
		if gotAuthOK {
			_, _ = conn.Write([]byte{0x01, 0x00})
		} else {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}

		req := make([]byte, 4)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		gotAtyp = req[3]
		if gotAtyp == 0x03 {
			dl := make([]byte, 1)
			_, _ = io.ReadFull(conn, dl)
			db := make([]byte, dl[0])
			_, _ = io.ReadFull(conn, db)
			gotDomain = string(db)
		}
		pb := make([]byte, 2)
		_, _ = io.ReadFull(conn, pb)
		port := binary.BigEndian.Uint16(pb)

		up, err := net.Dial("tcp", "127.0.0.1:"+itoa(int(port)))
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(up, conn)
			close(done)
		}()
		_, _ = io.Copy(conn, up)
		<-done
	}()

	_, portStr, _ := net.SplitHostPort(target.Listener.Addr().String())
	pCfg, err := ParseProxyURL("socks5://velox:secret!@"+ln.Addr().String(), false)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(pCfg, "auto", "", 3*time.Second, 0, false)
	defer client.Close()

	resp, err := client.Get(context.Background(), "http://velox-test.local:"+portStr+"/cdn-cgi/trace")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if !gotAuthOK || gotAtyp != 0x03 || gotDomain != "velox-test.local" {
		t.Fatalf("expected authOK=true atyp=0x03 domain=velox-test.local, got auth=%v atyp=%d domain=%q", gotAuthOK, gotAtyp, gotDomain)
	}
	tr := ParseTrace(resp.Body)
	if tr["warp"] != "plus" || tr["loc"] != "US" {
		t.Fatalf("unexpected trace body: %q", resp.Body)
	}
	if client.ActiveConns() != 0 {
		t.Fatalf("expected 0 active conns after close, got %d", client.ActiveConns())
	}
}

func TestTarpitProxyCancelsCleanlyWithZeroResidue(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Tarpit: intentionally hold open without responding
			go func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}(conn)
		}
	}()

	pCfg, _ := ParseProxyURL("socks5h://"+ln.Addr().String(), false)
	client := NewClient(pCfg, "auto", "", 600*time.Millisecond, 0, false)
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = client.Get(ctx, "http://never-responds.local/test")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error against tarpit proxy")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("tarpit took too long to cancel: %v", elapsed)
	}
	client.Close()
	if client.ActiveConns() != 0 {
		t.Fatalf("expected 0 active conns after tarpit cancel, got %d", client.ActiveConns())
	}
}

func TestAnalyzeAndDiffRuns(t *testing.T) {
	d := RunReport{Results: []Result{
		{ID: "chatgpt", Group: "ai", Name: "ChatGPT", Status: StatusChallenge, Region: "HK"},
		{ID: "youtube-premium", Group: "global", Name: "YouTube Premium", Status: StatusRegionBlock, Region: "CN"},
	}}
	p := RunReport{Results: []Result{
		{ID: "chatgpt", Group: "ai", Name: "ChatGPT", Status: StatusUnlocked, Region: "US"},
		{ID: "youtube-premium", Group: "global", Name: "YouTube Premium", Status: StatusUnlocked, Region: "US"},
	}}
	a := Analyze(IPInfo{GeoCountry: "HK", CFLoc: "HK", CFWarp: "off"}, d.Results)
	foundCN := false
	for _, w := range a.Warnings {
		if strings.Contains(w, "GL=CN") {
			foundCN = true
		}
	}
	if !foundCN {
		t.Fatalf("expected GL=CN warning, got %v", a.Warnings)
	}
	rows := DiffRuns(d, p)
	if len(rows) != 2 || rows[0].Delta != "↑" {
		t.Fatalf("unexpected diff rows: %+v", rows)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
