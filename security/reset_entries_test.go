package security

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/internal/storetest"
	"github.com/gorazana/defender/usecases"
)

// resetRecovery is the reset use case on tenant 7's tables with links on a
// fixed host, mail ready as given, mail kept in box.
func resetRecovery(t *testing.T, box *mailbox, ready bool) (context.Context, *usecases.Recovery) {
	t.Helper()
	ctx := scope.WithTenant(context.Background(), 7)
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, &usecases.Recovery{Users: users, Passwords: hasher{}, Tokens: repositories.AccountStore{}, Mail: box,
		Links: Links{Mailing: func(context.Context) bool { return ready }, Resolve: fixedBase}}
}

// mailedToken waits for the latest reset link mailed and returns its token.
func mailedToken(t *testing.T, box *mailbox) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if body := box.bodies(); strings.Contains(body, "/reset-password/") {
			parts := strings.Split(body, "/reset-password/")
			return strings.Fields(parts[len(parts)-1])[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no reset link was mailed")
	return ""
}

// ADR-23 R62.4: "Forgot password?" and "Send reset link" are one mechanism:
// one lifetime, and a newer link of either entry point invalidates the
// older one.
func TestSelfServiceAndAdministratorResetsShareOneMechanism(t *testing.T) {
	store := storetest.Open(t, nil)
	id := newAccount(t, store, 7)
	box := &mailbox{}
	ctx, recovery := resetRecovery(t, box, true)
	user, err := recovery.Users.FindByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Self-service first, then an administrator: the self-service link stops.
	before := time.Now()
	if err := recovery.RequestReset(ctx, user.Email); err != nil {
		t.Fatal(err)
	}
	selfToken := mailedToken(t, box)
	admin, err := recovery.IssueReset(ctx, user, usecases.ShowAndMail)
	if err != nil || admin.URL == "" {
		t.Fatalf("administrator reset = %+v, %v", admin, err)
	}
	if err := recovery.CheckReset(ctx, selfToken); err == nil {
		t.Fatal("an administrator's link left the self-service link usable")
	}
	if got := admin.Expires.Sub(before); got < usecases.ResetLifetime-time.Minute || got > usecases.ResetLifetime+time.Minute || usecases.ResetLifetime != 24*time.Hour {
		t.Fatalf("administrator link lifetime = %v; want 24 hours", got)
	}
	// And the reverse: a self-service request stops the administrator's link.
	adminToken := admin.URL[strings.LastIndex(admin.URL, "/")+1:]
	if err := recovery.CheckReset(ctx, adminToken); err != nil {
		t.Fatal(err)
	}
	if err := recovery.RequestReset(ctx, user.Email); err != nil {
		t.Fatal(err)
	}
	if err := recovery.CheckReset(ctx, adminToken); err == nil {
		t.Fatal("a self-service request left the administrator's link usable")
	}
	pending, err := recovery.Tokens.Pending(ctx, contracts.TokenReset, time.Now(), 10)
	if err != nil || len(pending) != 1 || pending[0].ExpiresAt.Sub(pending[0].CreatedAt) != usecases.ResetLifetime {
		t.Fatalf("pending reset links = %+v, %v; want one with the same lifetime", pending, err)
	}
}

// ADR-23 R62.4: self-service answers the same for an unknown address, an
// inactive account, mail not delivered and the issue limit, and issues
// nothing it cannot mail.
func TestSelfServiceResetHidesEveryOutcome(t *testing.T) {
	store := storetest.Open(t, nil)
	active := newAccount(t, store, 7)
	inactive := newAccount(t, store, 7)
	store.Exec(t, `UPDATE member_users SET status = ? WHERE tenant_id = 7 AND id = ?`, domain.StatusInactive, inactive)
	email := func(id uint) string {
		var address string
		if err := store.DB.Raw(`SELECT email FROM member_users WHERE tenant_id = 7 AND id = ?`, id).Scan(&address).Error; err != nil {
			t.Fatal(err)
		}
		return address
	}
	ctx, unmailed := resetRecovery(t, &mailbox{}, false)
	for _, address := range []string{"nobody@example.test", email(inactive), email(active)} {
		if err := unmailed.RequestReset(ctx, address); err != nil {
			t.Fatalf("RequestReset(%s) = %v", address, err)
		}
	}
	if pending, _ := unmailed.Tokens.Pending(ctx, contracts.TokenReset, time.Now(), 10); len(pending) != 0 {
		t.Fatalf("a link was issued while mail is not delivered: %+v", pending)
	}
	ctx, mailed := resetRecovery(t, &mailbox{}, true)
	for range usecases.IssueLimit + 2 {
		if err := mailed.RequestReset(ctx, email(active)); err != nil {
			t.Fatalf("RequestReset over the limit = %v", err)
		}
	}
}
