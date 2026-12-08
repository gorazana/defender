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
// R62.1): its invitation carries no URL and its Link calls are Forbidden.
func TestServiceActorsReceiveNoLink(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: &logMailer{}})
	sent := make(chan error, 4)
	accounts := inviteAccounts(sent)
	ctx := scope.With(context.Background(), scope.Scope{Tenant: 9, Actor: scope.Actor{ID: 5, Kind: scope.Service}})
	link, err := accounts.Invite(ctx, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
	if err != nil || link.URL != "" || link.Account == 0 || !link.Mailed {
		t.Fatalf("service invite = %+v, %v", link, err)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("invitation not sent")
	}
	_, err = accounts.Link(ctx, coresecurity.LinkRequest{Account: link.Account, Purpose: coresecurity.LinkInvitation})
	if errs.KindOf(err) != errs.Forbidden || errs.CodeOf(err) != "access.link.people_only" {
		t.Fatalf("service Link = %v", err)
	}
}
