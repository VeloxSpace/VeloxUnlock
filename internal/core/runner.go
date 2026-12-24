package core

import (
	"context"
	"sync"
	"sync/atomic"
)

// Probe represents a single executable detection check.
type Probe struct {
	ID       string
	Group    string
	SubGroup string
	Name     string
	Quick    bool
	Run      func(ctx context.Context, client *Client) Result
}

// ProgressFunc is called after each probe finishes (done is 1-based count).
type ProgressFunc func(done, total int, p Probe)

// RunPool executes probes with bounded concurrency and true context cancellation.
// Returns (results, peakConcurrency, complete, untestedIDs).
func RunPool(ctx context.Context, probes []Probe, concurrency int, client *Client) ([]Result, int64, bool, []string) {
	return RunPoolWithProgress(ctx, probes, concurrency, client, nil)
}

// RunPoolWithProgress is RunPool plus a per-probe completion callback (stderr progress).
func RunPoolWithProgress(ctx context.Context, probes []Probe, concurrency int, client *Client, progress ProgressFunc) ([]Result, int64, bool, []string) {
	if len(probes) == 0 {
		return nil, 0, true, nil
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > len(probes) {
		concurrency = len(probes)
	}

	results := make([]Result, len(probes))
	completed := make([]bool, len(probes))
	jobs := make(chan int, len(probes))
	for i := range probes {
		jobs <- i
	}
	close(jobs)

	var inFlight atomic.Int64
	var peak atomic.Int64
	var doneCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(concurrency)

	for range concurrency {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					continue
				}
				cur := inFlight.Add(1)
				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}
				r := safeRun(ctx, probes[idx], client)
				if ctx.Err() == nil || r.Status != StatusError {
					results[idx] = r
					completed[idx] = true
				}
				inFlight.Add(-1)
				if progress != nil {
					progress(int(doneCount.Add(1)), len(probes), probes[idx])
				}
			}
		}()
	}
	wg.Wait()

	var doneResults []Result
	var untested []string
	for i, p := range probes {
		if completed[i] {
			doneResults = append(doneResults, results[i])
		} else {
			untested = append(untested, p.ID)
		}
	}
	return doneResults, peak.Load(), len(untested) == 0, untested
}

func safeRun(ctx context.Context, p Probe, client *Client) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			res = Result{
				ID: p.ID, Group: p.Group, SubGroup: p.SubGroup, Name: p.Name,
				Status: StatusError, Confidence: ConfidenceLow, Detail: "Internal probe panic",
			}
		}
	}()
	return p.Run(ctx, client)
}
