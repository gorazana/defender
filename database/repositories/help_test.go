package repositories

import (
	"context"
	c "github.com/gorazana/core/contracts"
	"testing"
)

func TestHelpOwnerStatusRejectsUntrustedInvocation(t *testing.T) {
	scoped := c.WithTenantScope(context.Background(), c.TenantScope{TenantID: 9, Connection: "synthetic"})
	platform := c.NewHelpActor(1, 0, c.HelpPlatformOperator, []string{"tenancy.tenants.update", "tenancy.tenants.view"}, []string{"access"})
	for _, test := range []struct {
		ctx context.Context
		a   c.HelpActor
	}{
		{context.Background(), platform},
		{scoped, c.NewHelpActor(1, 9, c.HelpTenantAdmin, []string{"tenancy.tenants.update", "tenancy.tenants.view"}, []string{"access"})},
		{scoped, c.NewHelpActor(0, 0, c.HelpPlatformOperator, []string{"tenancy.tenants.update", "tenancy.tenants.view"}, []string{"access"})},
		{scoped, c.NewHelpActor(1, 0, c.HelpPlatformOperator, []string{"tenancy.tenants.view"}, []string{"access"})},
		{scoped, c.NewHelpActor(1, 0, c.HelpPlatformOperator, []string{"tenancy.tenants.update"}, []string{"access"})},
		{scoped, c.NewHelpActor(1, 0, c.HelpPlatformOperator, []string{"tenancy.tenants.update", "tenancy.tenants.view"}, nil)},
	} {
		if done, err := (HelpOwnerStatus{}).HasOwner(test.ctx, test.a); done || err == nil {
			t.Fatal("accepted untrusted owner-status invocation")
		}
	}
	ctx, cancel := context.WithCancel(scoped)
	cancel()
	if done, err := (HelpOwnerStatus{}).HasOwner(ctx, platform); done || err != context.Canceled {
		t.Fatal(done, err)
	}
}
