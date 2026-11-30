package repositories

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/gorazana/defender/domain"
)

func TestLandlordAccountDirectoryReadsOnlyLandlordIdentityAndStatus(t *testing.T) {
	p, tenant, _ := landlordTestDB(t)
	for id, status := range []string{domain.StatusActive, domain.StatusInactive, domain.StatusInvited, ""} {
		p.exec(t, `INSERT INTO users(id,name,email,password,status) VALUES(?,?,?,?,?)`, id+1, fmt.Sprintf("Operator %d", id+1), fmt.Sprintf("operator%d@example.test", id+1), "secret hash", status)
	}
	p.exec(t, `INSERT INTO users(id,name,email,password,status) VALUES(5,'Legacy','legacy@example.test','secret hash',NULL)`)
	p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password) VALUES(1,1,'Tenant member','member@example.test','secret hash')`)
	statements := traceSQL(t, p, tenant)
	got, err := NewUsers().LandlordAccountsByID(tenant, []uint{1, 2, 3, 4, 5, 0, 999, 1})
	if err != nil || len(got) != 5 {
		t.Fatalf("accounts = %#v, %v", got, err)
	}
	for id, status := range map[uint]string{1: domain.StatusActive, 2: domain.StatusInactive, 3: domain.StatusInvited, 4: domain.StatusActive, 5: domain.StatusActive} {
		if got[id].ID != id || got[id].Status != status || !strings.Contains(got[id].Email, "example.test") {
			t.Errorf("account %d = %#v, want status %q", id, got[id], status)
		}
	}
	if got[1].Name != "Operator 1" {
		t.Fatalf("tenant context selected a tenant account: %#v", got[1])
	}
	if len(*statements) != 1 || strings.Contains(strings.ToLower((*statements)[0]), "password") || strings.Contains((*statements)[0], "member_users") {
		t.Fatalf("identity projection = %v", *statements)
	}
	p.exec(t, `DELETE FROM users WHERE id=1`)
	if got, err := NewUsers().LandlordAccountsByID(context.Background(), []uint{1}); err != nil || len(got) != 0 {
		t.Fatalf("deleted account = %#v, %v", got, err)
	}
}

func TestLandlordAccountDirectoryBatchesAndPropagatesErrors(t *testing.T) {
	p, _, _ := landlordTestDB(t)
	ctx := context.Background()
	ids := make([]uint, 501)
	for i := range ids {
		ids[i] = uint(i + 1)
		p.exec(t, `INSERT INTO users(id,name,email,password,status) VALUES(?,?,?,?,?)`, ids[i], "Operator", fmt.Sprintf("operator%d@example.test", ids[i]), "secret hash", domain.StatusActive)
	}
	statements := traceSQL(t, p, ctx)
	got, err := NewUsers().LandlordAccountsByID(ctx, append(ids, ids[0], 0))
	if err != nil || len(got) != 501 || len(*statements) != 2 {
		t.Fatalf("batched accounts = %d, %v, statements %d", len(got), err, len(*statements))
	}
	*statements = nil
	if got, err := NewUsers().LandlordAccountsByID(ctx, []uint{0}); err != nil || len(got) != 0 || len(*statements) != 0 {
		t.Fatalf("empty accounts = %#v, %v, statements %v", got, err, *statements)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := NewUsers().LandlordAccountsByID(cancelled, ids); err == nil || len(got) != 0 {
		t.Fatalf("cancelled read = %d accounts, %v", len(got), err)
	}
	p.exec(t, `DROP TABLE users`)
	if got, err := NewUsers().LandlordAccountsByID(ctx, ids); err == nil || len(got) != 0 {
		t.Fatalf("storage failure = %d accounts, %v", len(got), err)
	}
}
