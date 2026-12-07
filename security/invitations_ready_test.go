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
	"github.com/gorazana/defender/internal/storetest"
	"github.com/gorazana/defender/usecases"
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

// ADR-23 R59.7.5: the InvitationsReady table.
func TestInvitationsReadyTable(t *testing.T) {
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
			if got := InvitationsReady(context.Background()); got != tc.want {
				t.Fatalf("InvitationsReady = %v, want %v", got, tc.want)
			}
		})
	}
}

func inviteAccounts(sent chan error) Accounts {
	return Accounts{Passwords: hasher{}, Sent: func(err error) { sent <- err },
		Compose: func(context.Context) (usecases.Compose, error) {
			return func(token string) (string, string) { return "Invitation", "/invitation/" + token }, nil
		}}
}

// With a mail log in production every invitation form is Unsupported and
// nothing is created.
func TestInviteWithMailLogInProductionIsUnsupported(t *testing.T) {
	storetest.Open(t, map[string]any{storetest.Env: "production", corecontracts.MailerBinding: &logMailer{}})
	accounts := inviteAccounts(make(chan error, 4))
	for _, tenant := range []scope.TenantID{0, 9} {
		ctx := scope.WithTenant(context.Background(), tenant)
		for _, inv := range []coresecurity.Invitation{
			{Name: "Member", Email: "member@example.test"},
			{Name: "Owner", Email: "owner@example.test", Owner: tenant != 0},
		} {
			if _, err := accounts.Invite(ctx, inv); errs.KindOf(err) != errs.Unsupported {
				t.Fatalf("tenant %d invite %+v: %v", tenant, inv, err)
			}
			if _, found, err := accounts.ByEmail(ctx, inv.Email); err != nil || found {
				t.Fatalf("tenant %d: %s found = %v, %v", tenant, inv.Email, found, err)
			}
		}
	}
}

// With a mail log in testing the invitation is created and the kept mail
// holds the accept link.
func TestInviteWithMailLogInTestingKeepsTheLink(t *testing.T) {
	mailer := &logMailer{}
	storetest.Open(t, map[string]any{storetest.Env: "testing", corecontracts.MailerBinding: mailer})
	sent := make(chan error, 1)
	ctx := scope.WithTenant(context.Background(), 9)
	id, err := inviteAccounts(sent).Invite(ctx, coresecurity.Invitation{Name: "Member", Email: "member@example.test"})
	if err != nil || id == 0 {
		t.Fatalf("invite = %d, %v", id, err)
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
	if len(kept) != 1 || kept[0].To != "member@example.test" || !strings.Contains(kept[0].Text, "/invitation/") {
		t.Fatalf("kept mail = %+v", kept)
	}
}
