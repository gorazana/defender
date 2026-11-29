package repositories

import (
	"context"
	"testing"
	"time"

	"github.com/gorazana/defender/contracts"
)

// PERF-F13 (PA-22): an invitation or reset link is used in the same
// transaction as the account writes, so a failure leaves the link usable
// and the account unchanged (before, the token was used first and a failed
// write locked an invited person out).
func redeemFixture(t *testing.T) (memberTestProvider, context.Context, accountRealm, contracts.Redemption) {
	t.Helper()
	p, ctx, _ := memberTestDB(t)
	now := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)
	p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status) VALUES (1,7,'Invited','invited@example.test','','invited')`)
	p.exec(t, `INSERT INTO member_account_tokens(tenant_id,id,user_id,purpose,email,token_hash,expires_at,created_at) VALUES (1,'tok',7,'invite','invited@example.test','h',?,?)`, now.Add(time.Hour).UnixMilli(), now.UnixMilli())
	p.exec(t, `INSERT INTO member_account_sessions(tenant_id,id,user_id,created_at) VALUES (1,'s1',7,1)`)
	realm := accountRealm{scoped: true, tenant: p.tenant(ctx)}
	return p, ctx, realm, contracts.Redemption{TokenID: "tok", UserID: 7, Email: "invited@example.test", PasswordHash: "new-hash", Activate: true, Now: now}
}

type accountState struct {
	Status   string
	Password string
	Verified bool
	Used     bool
	Ended    bool
}

func readAccount(t *testing.T, p memberTestProvider) accountState {
	t.Helper()
	var s accountState
	var verified, used, ended *int64
	row := p.orm.Raw(`SELECT u.status, u.password, (u.email_verified_at IS NOT NULL), (SELECT used_at IS NOT NULL FROM member_account_tokens WHERE id='tok'),
		(SELECT ended_at IS NOT NULL FROM member_account_sessions WHERE id='s1') FROM member_users u WHERE u.id = 7`).Row()
	if err := row.Scan(&s.Status, &s.Password, &verified, &used, &ended); err != nil {
		t.Fatal(err)
	}
	s.Verified, s.Used, s.Ended = verified != nil && *verified == 1, used != nil && *used == 1, ended != nil && *ended == 1
	return s
}

func TestRedeemInvitationIsOneTransaction(t *testing.T) {
	p, _, realm, redemption := redeemFixture(t)
	ok, err := redeem(realm, redemption)
	if err != nil || !ok {
		t.Fatalf("redeem = %v, %v", ok, err)
	}
	if got := readAccount(t, p); got != (accountState{Status: "active", Password: "new-hash", Verified: true, Used: true, Ended: true}) {
		t.Fatalf("after redeem: %+v", got)
	}
	// Single use.
	redemption.PasswordHash = "other"
	if ok, err := redeem(realm, redemption); err != nil || ok {
		t.Fatalf("second redeem = %v, %v", ok, err)
	}
	if got := readAccount(t, p); got.Password != "new-hash" {
		t.Fatalf("second redeem changed the account: %+v", got)
	}
}

func TestRedeemFailureKeepsTheInvitation(t *testing.T) {
	p, _, realm, redemption := redeemFixture(t)
	// The last write of the transaction fails.
	p.exec(t, `DROP TABLE member_account_sessions`)
	if ok, err := redeem(realm, redemption); err == nil || ok {
		t.Fatalf("redeem with a failing write = %v, %v; want an error", ok, err)
	}
	p.exec(t, `CREATE TABLE member_account_sessions(tenant_id INTEGER,id TEXT,user_id INTEGER,device TEXT,address TEXT,created_at INTEGER,last_seen_at INTEGER,ended_at INTEGER,ended_reason TEXT,PRIMARY KEY(tenant_id,id))`)
	p.exec(t, `INSERT INTO member_account_sessions(tenant_id,id,user_id,created_at) VALUES (1,'s1',7,1)`)
	if got := readAccount(t, p); got != (accountState{Status: "invited"}) {
		t.Fatalf("a failed redeem left changes: %+v", got)
	}
	// The link still works.
	if ok, err := redeem(realm, redemption); err != nil || !ok {
		t.Fatalf("retry = %v, %v", ok, err)
	}
}

func TestRedeemRefusesAChangedAccountWithoutUsingTheToken(t *testing.T) {
	for name, change := range map[string]string{
		"address changed":    `UPDATE member_users SET email = 'moved@example.test' WHERE id = 7`,
		"no longer invited":  `UPDATE member_users SET status = 'inactive' WHERE id = 7`,
		"token expired":      `UPDATE member_account_tokens SET expires_at = 1 WHERE id = 'tok'`,
		"token already used": `UPDATE member_account_tokens SET used_at = 1 WHERE id = 'tok'`,
	} {
		t.Run(name, func(t *testing.T) {
			p, _, realm, redemption := redeemFixture(t)
			p.exec(t, change)
			before := readAccount(t, p)
			if ok, err := redeem(realm, redemption); err != nil || ok {
				t.Fatalf("redeem = %v, %v; want false", ok, err)
			}
			if got := readAccount(t, p); got != before {
				t.Fatalf("refused redeem wrote: %+v → %+v", before, got)
			}
		})
	}
	// A reset needs an active account and keeps its status.
	p, _, realm, redemption := redeemFixture(t)
	p.exec(t, `UPDATE member_users SET status = 'active' WHERE id = 7`)
	redemption.Activate = false
	if ok, err := redeem(realm, redemption); err != nil || ok {
		t.Fatalf("an invitation redeemed as a reset = %v, %v", ok, err)
	}
	p.exec(t, `UPDATE member_account_tokens SET purpose = 'reset' WHERE id = 'tok'`)
	if ok, err := redeem(realm, redemption); err != nil || !ok {
		t.Fatalf("reset redeem = %v, %v", ok, err)
	}
	if got := readAccount(t, p); got.Status != "active" || got.Password != "new-hash" || !got.Used {
		t.Fatalf("after reset: %+v", got)
	}
}
