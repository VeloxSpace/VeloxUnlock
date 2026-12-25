package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedLimiterCapsPeakConcurrency(t *testing.T) {
	var cur, maxObs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := cur.Add(1)
		for {
			prev := maxObs.Load()
			if n <= prev || maxObs.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		cur.Add(-1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	lim := NewLimiter(3)
	c1 := NewClient(nil, "auto", "", 3*time.Second, 0, false)
	c2 := NewClient(nil, "auto", "", 3*time.Second, 0, false)
	c1.SetLimiter(lim)
	c2.SetLimiter(lim)
	defer c1.Close()
	defer c2.Close()

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cl := c1
			if idx%2 == 1 {
				cl = c2
			}
			_, _ = cl.Get(context.Background(), srv.URL)
		}(i)
	}
	wg.Wait()

	if maxObs.Load() > 3 || lim.Peak() > 3 {
		t.Fatalf("expected peak <= 3, got serverMax=%d limiterPeak=%d", maxObs.Load(), lim.Peak())
	}
	if lim.Peak() < 2 {
		t.Fatalf("expected concurrent utilization >= 2, got %d", lim.Peak())
	}
}

func TestHTTPProxyCONNECTPreservesBufferedBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Mock HTTP CONNECT proxy sending early tunnel bytes in the exact same TCP packet
	// as "200 Connection Established" (would be lost without bufferedConn).
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nEARLY_TUNNEL_BYTES")
	}()

	pCfg, err := ParseProxyURL("http://"+ln.Addr().String(), false)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(pCfg, "auto", "", 2*time.Second, 0, false)
	defer client.Close()

	conn, err := client.dialHTTPProxy(context.Background(), "buffered.local:443")
	if err != nil {
		t.Fatalf("dialHTTPProxy failed: %v", err)
	}
	defer conn.Close()

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("failed reading buffered bytes: %v", err)
	}
	if string(got) != "EARLY_TUNNEL_BYTES" {
		t.Fatalf("expected buffered bytes %q, got %q", "EARLY_TUNNEL_BYTES", string(got))
	}
}

func TestCrossOriginRedirectStripsSensitiveHeaders(t *testing.T) {
	var gotAuth, gotCookie, gotAPIKey string
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotAPIKey = r.Header.Get("X-Api-Key")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer dst.Close()

	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dst.URL+"/final", http.StatusFound)
	}))
	defer src.Close()

	client := NewClient(nil, "auto", "", 2*time.Second, 0, false)
	defer client.Close()
	_, err := client.Get(context.Background(), src.URL+"/start", map[string]string{
		"Authorization": "Bearer secret",
		"Cookie":        "sid=abc",
		"X-Api-Key":     "k123",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAuth != "" || gotCookie != "" || gotAPIKey != "" {
		t.Fatalf("sensitive headers leaked across origins: auth=%q cookie=%q key=%q", gotAuth, gotCookie, gotAPIKey)
	}
}

func TestRedirect303RewritesPOSTToGET(t *testing.T) {
	var gotMethod, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/submit" {
			http.Redirect(w, r, "/done", http.StatusSeeOther)
			return
		}
		gotMethod = r.Method
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 2*time.Second, 0, false)
	defer client.Close()
	_, err := client.Post(context.Background(), srv.URL+"/submit", "application/json", `{"hello":"world"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMethod != http.MethodGet || gotBody != "" {
		t.Fatalf("expected 303 redirect to rewrite POST->GET with empty body, got method=%q body=%q", gotMethod, gotBody)
	}
}

func TestBackfillIPVersionInferred(t *testing.T) {
	results := []Result{
		{ID: "a", IPVersion: "", Evidence: "http=200"},
		{ID: "b", IPVersion: "v6", Evidence: "http=200"},
	}
	BackfillIPVersion(results, "v4")
	if results[0].IPVersion != "v4" || !strings.Contains(results[0].Evidence, "ipVersion=v4(inferred)") {
		t.Fatalf("expected inferred v4 backfill, got %+v", results[0])
	}
	if results[1].IPVersion != "v6" || strings.Contains(results[1].Evidence, "inferred") {
		t.Fatalf("expected existing v6 preserved without inferred tag, got %+v", results[1])
	}
}

func TestDiffRunsErrorDeltaUnknown(t *testing.T) {
	direct := RunReport{Results: []Result{
		{ID: "paramount", Group: "global", Name: "Paramount+", Status: StatusError},
		{ID: "gemini", Group: "ai", Name: "Google Gemini", Status: StatusUnlocked, Region: "US"},
		{ID: "netflix", Group: "global", Name: "Netflix", Status: StatusPartial},
	}}
	proxy := RunReport{Results: []Result{
		{ID: "paramount", Group: "global", Name: "Paramount+", Status: StatusRegionBlock},
		{ID: "gemini", Group: "ai", Name: "Google Gemini", Status: StatusError},
		{ID: "netflix", Group: "global", Name: "Netflix", Status: StatusUnlocked, Region: "US"},
	}}
	rows := DiffRuns(direct, proxy)
	want := map[string]string{"paramount": "?", "gemini": "?", "netflix": "↑"}
	for _, r := range rows {
		if r.Delta != want[r.ID] {
			t.Fatalf("delta %s=%q want %q", r.ID, r.Delta, want[r.ID])
		}
	}
}

func TestBackfillPlayRegion(t *testing.T) {
	results := []Result{{ID: "google-play", Status: StatusReachable}}
	BackfillPlayRegion(results, "US")
	if results[0].Status != StatusUnlocked || results[0].Region != "US" {
		t.Fatalf("play backfill failed: %+v", results[0])
	}
	cn := []Result{{ID: "google-play", Status: StatusReachable}}
	BackfillPlayRegion(cn, "CN")
	if cn[0].Status != StatusReachable {
		t.Fatalf("CN must not upgrade: %+v", cn[0])
	}
}

func TestBackfillSpotifyRegion(t *testing.T) {
	results := []Result{{ID: "spotify", Status: StatusError, Evidence: "status=320; launched=absent; cc=?"}}
	BackfillSpotifyRegion(results, "US")
	if results[0].Status != StatusUnlocked || results[0].Region != "US" {
		t.Fatalf("spotify US backfill: %+v", results[0])
	}
	cn := []Result{{ID: "spotify", Status: StatusError, Evidence: "status=320"}}
	BackfillSpotifyRegion(cn, "CN")
	if cn[0].Status != StatusError {
		t.Fatalf("spotify CN must stay ERROR: %+v", cn[0])
	}
}

func TestBackfillSpotifyRegionNetworkErrorStays(t *testing.T) {
	results := []Result{{ID: "spotify", Status: StatusError, Evidence: "http=0"}}
	BackfillSpotifyRegion(results, "US")
	if results[0].Status != StatusError {
		t.Fatalf("network error must stay ERROR: %+v", results[0])
	}
}
