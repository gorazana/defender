package security

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/internal/storetest"
)

// plainMailer reports nothing about delivery and keeps nothing.
type plainMailer struct{}

func (plainMailer) Send(context.Context, string, string, string) error { return nil }

// configuredMailer reports configured delivery.
type configuredMailer struct {
	plainMailer
	configured bool
	err        error
}

func (m configuredMailer) DeliveryConfigured(context.Context) (bool, error) {
	return m.configured, m.err
}

// logMailer keeps what it sends (a development or test transport) and
// reports no configured delivery.
type logMailer struct {
	mu   sync.Mutex
	sent []corecontracts.SentMail
}

func (m *logMailer) Send(_ context.Context, to, subject, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, corecontracts.SentMail{To: to, Subject: subject, Text: text})
	return nil
}

func (m *logMailer) Sent() []corecontracts.SentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]corecontracts.SentMail(nil), m.sent...)
}

func (*logMailer) DeliveryConfigured(context.Context) (bool, error) { return false, nil }

// ADR-23 R59.7.5, R62.2: the MailReady table (renamed from
// InvitationsReady); it decides only whether links are also mailed.
func TestMailReadyTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mailer corecontracts.Mailer // nil: no mailer bound
		env    string
		want   bool
	}{
		{"no mailer", nil, "local", false},
		{"configured delivery", configuredMailer{configured: true}, "production", true},
		{"mail log in local", &logMailer{}, "local", true},
		{"mail log in testing", &logMailer{}, " Testing ", true},
		{"mail log in production", &logMailer{}, " PRODUCTION ", false},
		{"mail log with app.env empty", &logMailer{}, "", false},
		{"mailer with neither interface", plainMailer{}, "local", false},
		{"delivery not configured", configuredMailer{}, "local", false},
		{"delivery status error", configuredMailer{configured: true, err: errors.New("down")}, "local", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bound := map[string]any{storetest.Env: tc.env}
			if tc.mailer != nil {
				bound[corecontracts.MailerBinding] = tc.mailer
			}
			storetest.Open(t, bound)
			if got := MailReady(context.Background()); got != tc.want {
				t.Fatalf("MailReady = %v, want %v", got, tc.want)
			}
		})
	}
}

// fixedBase resolves every realm's links on one test host.
func fixedBase(_ context.Context, purpose string) (string, error) {
	if purpose == contracts.TokenInvite {
		return "https://realm.example.test/invitation/", nil
	}
	return "https://realm.example.test/reset-password/", nil
}

func inviteAccounts(sent chan error) Accounts {
	return Accounts{Passwords: hasher{}, Sent: func(err error) { sent <- err }, Base: fixedBase}
}

// With a mail log in production every invitation is created and its link
// returned with Mailed false; no mail is kept (ADR-23 R62.2).
func TestInviteWithMailLogInProductionReturnsTheLinkUnmailed(t *testing.T) {
	mailer := &logMailer{}
	storetest.Open(t, map[string]any{storetest.Env: "production", corecontracts.MailerBinding: mailer})
	accounts := inviteAccounts(make(chan error, 4))
	for _, tenant := range []scope.TenantID{0, 9} {
		ctx := scope.WithTenant(context.Background(), tenant)
		for _, inv := range []coresecurity.Invitation{
			{Name: "Member", Email: "member@example.test"},
			{Name: "Owner", Email: "owner@example.test", Owner: tenant != 0},
		} {
			link, err := accounts.Invite(ctx, inv)
			if err != nil || link.Mailed || !strings.HasPrefix(link.URL, "https://realm.example.test/invitation/") || link.Account == 0 {
				t.Fatalf("tenant %d invite %+v: %+v, %v", tenant, inv, link, err)
			}
			if account, found, err := accounts.ByEmail(ctx, inv.Email); err != nil || !found || account.Active {
				t.Fatalf("tenant %d: %s = %+v, %v, %v", tenant, inv.Email, account, found, err)
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	if kept := mailer.Sent(); len(kept) != 0 {
		t.Fatalf("a link was kept in a production mail log: %d mails", len(kept))
	}
}

// With a mail log in testing the invitation is mailed and the kept mail
// holds the same link the call returned.
func TestInviteWithMailLogInTestingMailsTheLink(t *testing.T) {
	mailer := &logMailer{}
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: mailer})
	sent := make(chan error, 1)
	ctx := scope.WithTenant(context.Background(), 9)
	link, err := inviteAccounts(sent).Invite(ctx, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
	if err != nil || link.Account == 0 || !link.Mailed {
		t.Fatalf("invite = %+v, %v", link, err)
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invitation not sent")
	}
	kept := mailer.Sent()
	if len(kept) != 1 || kept[0].To != "member@example.test" || !strings.Contains(kept[0].Text, link.URL) {
		t.Fatalf("kept mail = %+v", kept)
	}
}

// No address: a link is never issued without its realm's host, and nothing
// is written (ADR-23 R62.2).
func TestInviteWithoutAnAddressWritesNothing(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: &logMailer{}})
	accounts := Accounts{Passwords: hasher{}, Base: func(context.Context, string) (string, error) { return "", noAddress(nil) }}
	ctx := scope.WithTenant(context.Background(), 9)
	_, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
	if errs.KindOf(err) != errs.Unavailable || errs.CodeOf(err) != "access.link.no_address" {
		t.Fatalf("invite without an address = %v", err)
	}
	if _, found, err := accounts.ByEmail(ctx, "member@example.test"); found || err != nil {
		t.Fatalf("an account was written: %v, %v", found, err)
	}
}

// A Service actor (bearer API credential) never receives a link (ADR-23
// R62.1) and creates no invitation (R64.3 §2): Invite is Forbidden with no
// account written and no mail sent, and its Link calls are Forbidden.
func TestServiceActorsReceiveNoLink(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: &logMailer{}})
	sent := make(chan error, 4)
	accounts := inviteAccounts(sent)
	service := scope.With(context.Background(), scope.Scope{Tenant: 9, Actor: scope.Actor{ID: 5, Kind: scope.Service}})
	for _, inv := range []coresecurity.Invitation{
		{Name: "Member", Email: "member@example.test"},
		{Name: "Owner", Email: "owner@example.test", Owner: true},
	} {
		link, err := accounts.Invite(service, inv)
		if errs.KindOf(err) != errs.Forbidden || errs.CodeOf(err) != "access.link.people_only" || link != (coresecurity.Link{}) {
			t.Fatalf("service invite %s = %+v, %v", inv.Email, link, err)
		}
		if _, found, err := accounts.ByEmail(service, inv.Email); found || err != nil {
			t.Fatalf("a service invite wrote %s: %v, %v", inv.Email, found, err)
		}
	}
	person := scope.With(context.Background(), scope.Scope{Tenant: 9, Actor: scope.Actor{ID: 4, Kind: scope.User}})
	link, err := accounts.Invite(person, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
	if err != nil || link.URL == "" {
		t.Fatalf("person invite = %+v, %v", link, err)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("invitation not sent")
	}
	select {
	case err := <-sent:
		t.Fatalf("a refused service invite sent mail: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	for _, purpose := range []coresecurity.LinkPurpose{coresecurity.LinkInvitation, coresecurity.LinkReset} {
		_, err = accounts.Link(service, coresecurity.LinkRequest{Account: link.Account, Purpose: purpose})
		if errs.KindOf(err) != errs.Forbidden || errs.CodeOf(err) != "access.link.people_only" {
			t.Fatalf("service Link %s = %v", purpose, err)
		}
	}
}

// Each token records whether the call that issued it handed it to a
// delivering mailer, and Pending reports it; a renewal lists the renewal's
// value (ADR-23 R64.3 §4). Installation and tenant realms alike.
func TestPendingReportsWhetherTheLinkWasMailed(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: &logMailer{}})
	ready := false
	sent := make(chan error, 8)
	accounts := Accounts{Passwords: hasher{}, Sent: func(err error) { sent <- err }, Base: fixedBase, Ready: func(context.Context) bool { return ready }}
	for _, tenant := range []scope.TenantID{0, 9} {
		ctx := scope.With(context.Background(), scope.Scope{Tenant: tenant, Actor: scope.Actor{ID: 4, Kind: scope.User}})
		mailed := func(want bool) {
			t.Helper()
			recovery, _, err := accounts.recovery(ctx)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := recovery.Pending(ctx, contracts.TokenInvite, repositories.AccountsByID)
			if err != nil || len(pending) != 1 || pending[0].Mailed != want {
				t.Fatalf("tenant %d: pending = %+v, %v; want one with Mailed %v", tenant, pending, err, want)
			}
		}
		ready = false
		link, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
		if err != nil || link.Mailed {
			t.Fatalf("tenant %d: unmailed invite = %+v, %v", tenant, link, err)
		}
		mailed(false)
		ready = true
		renewed, err := accounts.Link(ctx, coresecurity.LinkRequest{Account: link.Account, Purpose: coresecurity.LinkInvitation})
		if err != nil || !renewed.Mailed {
			t.Fatalf("tenant %d: mailed renewal = %+v, %v", tenant, renewed, err)
		}
		<-sent
		mailed(true)
	}
}

// A tenant may have several owners (ADR-23 R64.3 §3): a second owner
// invitation succeeds while the first is pending, both are listed as
// owners, and only an address already in the tenant is Conflict.
func TestATenantHasSeveralOwners(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: &logMailer{}})
	sent := make(chan error, 8)
	accounts := inviteAccounts(sent)
	ctx := scope.With(context.Background(), scope.Scope{Tenant: 9, Actor: scope.Actor{ID: 4, Kind: scope.User}})
	first, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "First", Email: "first@example.test", Owner: true})
	if err != nil {
		t.Fatal(err)
	}
	second, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "Second", Email: "second@example.test", Owner: true})
	if err != nil || second.Account == first.Account {
		t.Fatalf("second owner = %+v, %v", second, err)
	}
	// Both invitations are mailed in the background; wait for them so no
	// send outlives this test's application.
	for range 2 {
		select {
		case err := <-sent:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("invitation not sent")
		}
	}
	pending, err := accounts.Pending(ctx, coresecurity.LinkInvitation)
	if err != nil || len(pending) != 2 || !pending[0].Owner || !pending[1].Owner {
		t.Fatalf("pending owners = %+v, %v", pending, err)
	}
	if _, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "Other", Email: "FIRST@example.test", Owner: true}); errs.KindOf(err) != errs.Conflict {
		t.Fatalf("an address already in the tenant = %v; want Conflict", err)
	}
	if account, found, err := accounts.ByEmail(ctx, "first@example.test"); err != nil || !found || account.Name != "First" || !account.Owner {
		t.Fatalf("the first owner changed: %+v, %v, %v", account, found, err)
	}
}
