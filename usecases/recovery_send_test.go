package usecases

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type slowMail struct {
	inFlight, peak atomic.Int64
	release        chan struct{}
	deadlines      atomic.Int64
}

func (m *slowMail) Send(ctx context.Context, _, _, _ string) error {
	if _, ok := ctx.Deadline(); ok {
		m.deadlines.Add(1)
	}
	n := m.inFlight.Add(1)
	for {
		p := m.peak.Load()
		if n <= p || m.peak.CompareAndSwap(p, n) {
			break
		}
	}
	defer m.inFlight.Add(-1)
	select {
	case <-m.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// PERF-F13 (PA-22): background account emails carry a deadline and at most
// SendConcurrency run at once; the caller never waits.
func TestRecoverySendsAreBounded(t *testing.T) {
	mail := &slowMail{release: make(chan struct{})}
	var done sync.WaitGroup
	var failures atomic.Int64
	r := &Recovery{Mail: mail, Sent: func(err error) {
		if errors.Is(err, context.Canceled) {
			failures.Add(1)
		}
		done.Done()
	}}
	const sends = SendConcurrency * 3
	done.Add(sends)
	started := time.Now()
	for range sends {
		r.send(context.Background(), "someone@example.test", func(string) (string, string) { return "s", "t" }, "token")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("the caller waited %s for the sends", waited)
	}
	time.Sleep(100 * time.Millisecond)
	if peak := mail.peak.Load(); peak != SendConcurrency {
		t.Fatalf("%d sends in flight, want the bound %d", peak, SendConcurrency)
	}
	close(mail.release)
	done.Wait()
	if mail.peak.Load() > SendConcurrency || mail.deadlines.Load() != sends || failures.Load() != 0 {
		t.Fatalf("peak %d, %d with deadlines, %d failures", mail.peak.Load(), mail.deadlines.Load(), failures.Load())
	}
}
