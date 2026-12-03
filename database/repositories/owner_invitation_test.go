package repositories

import (
	"errors"
	coresecurity "github.com/gorazana/core/contracts/security"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

func TestInvitedOwnerRemainsScopedAndCanUseTemporaryPasswordFallback(t *testing.T) {
	p, ctx, other := memberTestDB(t)
	db := p.tenant(ctx)
	definitions := []coresecurity.Permission{{Name: "access.dashboard.view"}}
	user := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "synthetic-hash", Status: domain.StatusInvited}
	if _, err := provisionTenantOwner(db, definitions, user); err != nil {
		t.Fatal(err)
	}
	owner, err := tenantOwner(db)
	if err != nil || owner.Status != domain.StatusInvited || owner.PasswordChangeRequired {
		t.Fatalf("invited owner: %#v, %v", owner, err)
	}
	if _, err := tenantOwner(p.tenant(other)); !errors.Is(err, corecontracts.ErrTenantOwnerMissing) {
		t.Fatalf("owner leaked across tenant scope: %v", err)
	}
	if _, err := resetTenantOwnerPassword(db, "synthetic-replacement"); err != nil {
		t.Fatal(err)
	}
	owner, err = tenantOwner(db)
	if err != nil || owner.Status != domain.StatusActive || !owner.PasswordChangeRequired {
		t.Fatalf("temporary fallback: %#v, %v", owner, err)
	}
	if _, err := db.Model(&entities.MemberUser{}).Where("id = ?", owner.ID).Update("status", domain.StatusInactive); err != nil {
		t.Fatal(err)
	}
	if _, err := resetTenantOwnerPassword(db, "another-synthetic-replacement"); err != nil {
		t.Fatal(err)
	}
	owner, err = tenantOwner(db)
	if err != nil || owner.Status != domain.StatusInactive {
		t.Fatalf("reset reactivated an inactive owner: %#v, %v", owner, err)
	}
}
