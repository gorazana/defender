package repositories

import (
	"context"
	core "github.com/gorazana/core/contracts"
	"testing"
	"time"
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
	parent = core.WithTenantScope(parent, core.TenantScope{TenantID: 42, Connection: "tenant-store"})
	wrapper := &externalHTTPContext{current: parent}
	captured := persistenceContext(wrapper)
	wrapper.current = context.Background()
	if scope, ok := core.TenantScopeFrom(captured); !ok || scope.TenantID != 42 || scope.Connection != "tenant-store" {
		t.Fatal("scope values lost")
	}
	cancel()
	if captured.Err() != context.Canceled {
		t.Fatal("request cancellation lost")
	}
	if persistenceContext(parent) != parent {
		t.Fatal("ordinary context changed")
	}
}
