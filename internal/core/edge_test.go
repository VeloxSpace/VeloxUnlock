package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRedactSecretsAndTokens(t *testing.T) {
	in := "socks5h://alice:s3cr3tPass@127.0.0.1:40000 Authorization: Bearer abc.def.ghi key=mykey123 identifier_token=tok999"
	out := Redact(in)
	for _, secret := range []string{"s3cr3tPass", "abc.def.ghi", "mykey123", "tok999"} {
		if strings.Contains(out, secret) {
			t.Fatalf("expected secret %q to be redacted, got %q", secret, out)
		}
	}
	if !strings.Contains(out, "***") {
		t.Fatalf("expected redaction markers, got %q", out)
	}
}

func TestLoadProxyConfigFileEnvAndInlineWarn(t *testing.T) {
	// Inline flag credentials trigger warning
	cfg, warn, err := LoadProxyConfig("socks5://user:pass@127.0.0.1:1080", "", false)
	if err != nil || !warn || cfg == nil {
		t.Fatalf("expected inline warning, got cfg=%v warn=%v err=%v", cfg, warn, err)
	}
	if strings.Contains(cfg.SafeDisplayProxy(), "pass") {
		t.Fatalf("SafeDisplayProxy leaked password: %s", cfg.SafeDisplayProxy())
	}

	// File-based credentials suppress ps warning
	tmp := t.TempDir() + "/proxy.conf"
	if err := writeTestFile(tmp, "# comment\nsocks5h://fileu:filep@127.0.0.1:40000\n"); err != nil {
		t.Fatal(err)
	}
	cfg2, warn2, err := LoadProxyConfig("", tmp, false)
	if err != nil || warn2 || cfg2.Username != "fileu" || cfg2.Password != "filep" {
		t.Fatalf("unexpected file proxy load: cfg=%+v warn=%v err=%v", cfg2, warn2, err)
	}

	// Env-based credentials
	t.Setenv("VELOX_PROXY", "socks5h://127.0.0.1:40000")
	t.Setenv("VELOX_PROXY_USER", "envu")
	t.Setenv("VELOX_PROXY_PASS", "envp")
	cfg3, warn3, err := LoadProxyConfig("", "", false)
	if err != nil || warn3 || cfg3.Username != "envu" || cfg3.Password != "envp" {
		t.Fatalf("unexpected env proxy load: cfg=%+v warn=%v err=%v", cfg3, warn3, err)
	}
}

func TestSlowDripResponseTimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			for range 20 {
				_, _ = w.Write([]byte("a"))
				f.Flush()
				time.Sleep(120 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 350*time.Millisecond, 0, false)
	defer client.Close()
	resp, err := client.Get(context.Background(), srv.URL)
	if err == nil && len(resp.Body) >= 20 {
		t.Fatal("expected slow-drip response to time out or truncate before completion")
	}
	if client.ActiveConns() != 0 {
		t.Fatalf("expected 0 active conns, got %d", client.ActiveConns())
	}
}

func TestDNSFailure(t *testing.T) {
	client := NewClient(nil, "auto", "", 2*time.Second, 0, false)
	defer client.Close()
	if _, err := client.Get(context.Background(), "http://nonexistent-host.invalid/"); err == nil {
		t.Fatal("expected DNS failure error")
	}
}

func TestMidTLSDrop(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 16)
		_, _ = conn.Read(buf) // read start of ClientHello then drop abruptly
		_ = conn.Close()
	}()

	client := NewClient(nil, "auto", "", 2*time.Second, 0, true)
	defer client.Close()
	if _, err := client.Get(context.Background(), "https://"+ln.Addr().String()+"/"); err == nil {
		t.Fatal("expected error on mid-TLS disconnect")
	}
}

func TestRedirectLoopStopsCleanly(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 2*time.Second, 0, false)
	defer client.Close()
	_, err := client.Get(context.Background(), srv.URL+"/loop")
	if err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected too many redirects error, got %v", err)
	}
}

func TestOversizedBodyCapped(t *testing.T) {
	big := bytes.Repeat([]byte("X"), 3*1024*1024) // 3 MB
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write(big)
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 3*time.Second, 0, false)
	defer client.Close()
	resp, err := client.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Truncated || len(resp.Body) != MaxBodyBytes {
		t.Fatalf("expected truncated body of %d bytes, got truncated=%v len=%d", MaxBodyBytes, resp.Truncated, len(resp.Body))
	}
}

func TestGzipBombCapped(t *testing.T) {
	// 12 MB of zeros compresses to ~12 KB gzip payload — must cap at MaxDecompressedBytes (1 MB).
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	zeros := make([]byte, 64*1024)
	for range 192 {
		_, _ = gz.Write(zeros)
	}
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 3*time.Second, 0, false)
	defer client.Close()
	resp, err := client.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Truncated || len(resp.Body) > MaxDecompressedBytes {
		t.Fatalf("expected gzip bomb capped at %d bytes, got truncated=%v len=%d", MaxDecompressedBytes, resp.Truncated, len(resp.Body))
	}
}

func TestSOCKS5WrongPasswordAndMidClose(t *testing.T) {
	// Wrong password
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	go func() {
		c, err := ln1.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte{0x05, 0x02})
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte{0x01, 0x01}) // auth fail
	}()
	p1, _ := ParseProxyURL("socks5://user:wrongpass@"+ln1.Addr().String(), false)
	c1 := NewClient(p1, "auto", "", 2*time.Second, 0, false)
	defer c1.Close()
	if _, err := c1.Get(context.Background(), "http://example.com/"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "auth") {
		t.Fatalf("expected SOCKS5 auth failure, got %v", err)
	} else if strings.Contains(err.Error(), "wrongpass") {
		t.Fatalf("password leaked in error: %v", err)
	}

	// Mid-handshake close
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		_, _ = io.ReadAll(io.LimitReader(c, 3))
		_ = c.Close()
	}()
	p2, _ := ParseProxyURL("socks5h://"+ln2.Addr().String(), false)
	c2 := NewClient(p2, "auto", "", 2*time.Second, 0, false)
	defer c2.Close()
	if _, err := c2.Get(context.Background(), "http://example.com/"); err == nil {
		t.Fatal("expected error when proxy closes mid-handshake")
	}
}

func TestWatchdogTruncationProducesIncompleteAndNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	client := NewClient(nil, "auto", "", 500*time.Millisecond, 0, false)
	defer client.Close()

	probes := []Probe{
		{ID: "p1", Group: "ai", Name: "Fast", Run: func(ctx context.Context, c *Client) Result {
			return Result{ID: "p1", Group: "ai", Name: "Fast", Status: StatusUnlocked, Confidence: ConfidenceHigh}
		}},
		{ID: "p2", Group: "ai", Name: "Slow", Run: func(ctx context.Context, c *Client) Result {
			select {
			case <-ctx.Done():
				return Result{ID: "p2", Group: "ai", Name: "Slow", Status: StatusError, Confidence: ConfidenceLow}
			case <-time.After(3 * time.Second):
				return Result{ID: "p2", Group: "ai", Name: "Slow", Status: StatusUnlocked}
			}
		}},
		{ID: "p3", Group: "ai", Name: "Queued", Run: func(ctx context.Context, c *Client) Result {
			return Result{ID: "p3", Group: "ai", Name: "Queued", Status: StatusUnlocked}
		}},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	results, _, complete, untested := RunPool(ctx, probes, 1, client)
	client.Close()

	if complete || len(untested) == 0 {
		t.Fatalf("expected incomplete run with untested IDs, got complete=%v untested=%v results=%d", complete, untested, len(results))
	}
	time.Sleep(50 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
	}
}

func TestCompareFamilyWarning(t *testing.T) {
	if w := CompareFamilyWarning(IPInfo{ExitFamily: "v4"}, IPInfo{ExitFamily: "v6"}); !strings.Contains(w, "mismatch") {
		t.Fatalf("expected family mismatch warning, got %q", w)
	}
	if w := CompareFamilyWarning(IPInfo{ExitFamily: "v4"}, IPInfo{ExitFamily: "v4"}); w != "" {
		t.Fatalf("unexpected warning for matching families: %q", w)
	}
}
