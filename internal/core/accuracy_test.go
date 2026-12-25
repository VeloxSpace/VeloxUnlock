package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Regression: the per-request timeout used to start before queueing for a
// limiter slot, so in a full run late probes timed out while waiting and
// reported spurious ERRORs. Queue wait must not consume the timeout.
func TestLimiterQueueWaitDoesNotConsumeTimeout(t *testing.T) {
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := NewClient(nil, "auto", "", 100*time.Millisecond, 0, false)
	client.SetLimiter(NewLimiter(1))

	slowDone := make(chan error, 1)
	go func() {
		// Slow request holds the only slot; give it a generous timeout.
		_, err := client.Do(context.Background(), srv.URL+"/slow", RequestOptions{Timeout: 2 * time.Second})
		slowDone <- err
	}()
	<-entered // slot is held

	// This request queues ~300ms behind the slow one, longer than its
	// 100ms timeout; it must still succeed once it gets the slot.
	resp, err := client.Do(context.Background(), srv.URL+"/fast", RequestOptions{Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("queued request failed (queue wait ate its timeout): %v", err)
	}
	if resp == nil || resp.Status != 200 {
		t.Fatalf("unexpected queued response: %+v", resp)
	}
	if err := <-slowDone; err != nil {
		t.Fatalf("slow request failed: %v", err)
	}
}
