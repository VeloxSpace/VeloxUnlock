package core

import (
	"context"
	"sync/atomic"
)

// Limiter is a request-level concurrency semaphore shared across clients (e.g. Direct + Proxy in --compare).
// Peak tracks the true maximum number of simultaneously active HTTP requests.
type Limiter struct {
	sem      chan struct{}
	inFlight atomic.Int64
	peak     atomic.Int64
}

// NewLimiter creates a request-level concurrency limiter with the given cap.
func NewLimiter(limit int) *Limiter {
	if limit < 1 {
		limit = 1
	}
	return &Limiter{sem: make(chan struct{}, limit)}
}

// Acquire blocks until a request slot is available or ctx is cancelled.
func (l *Limiter) Acquire(ctx context.Context) error {
	if l == nil {
		return nil
	}
	select {
	case l.sem <- struct{}{}:
		cur := l.inFlight.Add(1)
		for {
			prev := l.peak.Load()
			if cur <= prev || l.peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Release frees a previously acquired request slot.
func (l *Limiter) Release() {
	if l == nil {
		return
	}
	l.inFlight.Add(-1)
	<-l.sem
}

// Peak returns the highest observed simultaneous active request count.
func (l *Limiter) Peak() int64 {
	if l == nil {
		return 0
	}
	return l.peak.Load()
}
