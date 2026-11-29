package security_test

import (
	"context"
	"testing"

	"github.com/gorazana/defender/security"
)

func TestSessionsRejectMissingRequestContext(t *testing.T) {
	adapter := &security.Sessions{}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if err := adapter.Login(ctx, 7); err == nil {
			t.Fatal("login accepted an absent HTTP session")
		}
		if id, err := adapter.UserID(ctx); err == nil || id != 0 {
			t.Fatal("identity resolved without an HTTP session")
		}
		if err := adapter.Logout(ctx); err == nil {
			t.Fatal("logout accepted an absent HTTP session")
		}
	}
}
