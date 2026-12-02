package repositories

import (
	"context"
	"testing"
	"time"

	"github.com/gorazana/core/kernel/scope"
)

type externalHTTPContext struct{ current context.Context }

func (c *externalHTTPContext) Deadline() (time.Time, bool) { return c.current.Deadline() }
func (c *externalHTTPContext) Done() <-chan struct{}       { return c.current.Done() }
func (c *externalHTTPContext) Err() error                  { return c.current.Err() }
func (c *externalHTTPContext) Value(k any) any             { return c.current.Value(k) }
func (c *externalHTTPContext) Context() context.Context    { return c.current }
func TestExternalOperationContextPreservesCancellationAndSnapshot(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	want := scope.Scope{Tenant: 42, Unit: "records.case:9@42", Actor: scope.Actor{ID: 7, Kind: scope.User}, Correlation: "request-42", Causation: "event-7", Locale: "fr", TimeZone: "Europe/Paris"}
	parent = scope.With(parent, want)
	wrapper := &externalHTTPContext{current: parent}
	captured := persistenceContext(wrapper)
	wrapper.current = context.Background()
	if got := scope.From(captured); got != want {
		t.Fatalf("scope snapshot = %+v; want %+v", got, want)
	}
	cancel()
	if captured.Err() != context.Canceled {
		t.Fatal("request cancellation lost")
	}
	if persistenceContext(parent) != parent {
		t.Fatal("ordinary context changed")
	}
}
