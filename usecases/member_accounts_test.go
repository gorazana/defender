package usecases_test

import (
	"context"
	"errors"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

type memberUsers struct{ *directory }

func (m memberUsers) FindByEmail(_ context.Context, email string) (*domain.User, error) {
	for id, u := range m.users {
		if u.Email == email {
			return m.hydrate(id), nil
		}
	}
	return nil, contracts.ErrUserNotFound
}

type personRecords map[string]contracts.PersonAccount

func (r personRecords) Find(_ context.Context, id string) (contracts.PersonAccount, bool, error) {
	rec, ok := r[id]
	return rec, ok, nil
}
func (r personRecords) Save(_ context.Context, rec contracts.PersonAccount) error {
	r[rec.PersonID] = rec
	return nil
}
func (r personRecords) Delete(_ context.Context, id string) error { delete(r, id); return nil }

// links is an in-memory AccountPersonLinks: person → account.
type links struct {
	byPerson map[string]uint
	refuse   error
}

func (l *links) PersonOf(_ context.Context, account uint) (string, error) {
	for p, a := range l.byPerson {
		if a == account {
			return p, nil
		}
	}
	return "", nil
}
func (l *links) PeopleOf(context.Context, []uint) (map[uint]string, error) { return nil, nil }
func (l *links) AccountOfPerson(_ context.Context, person string) (uint, error) {
	a, ok := l.byPerson[person]
	if !ok {
		return 0, corecontracts.ErrMemberPersonMissing
	}
	return a, nil
}
func (l *links) LinkAccount(_ context.Context, link corecontracts.AccountPersonLink) error {
	if l.refuse != nil {
		return l.refuse
	}
	current, ok := l.byPerson[link.PersonID]
	if !ok {
		return corecontracts.ErrMemberPersonMissing
	}
	if current != 0 && current != link.AccountID {
		return corecontracts.ErrMemberPersonLinked
	}
	for p, a := range l.byPerson {
		if a == link.AccountID && p != link.PersonID {
			return corecontracts.ErrMemberAccountLinked
		}
	}
	l.byPerson[link.PersonID] = link.AccountID
	return nil
}

func (l *links) UnlinkAccount(_ context.Context, account, _ uint) error {
	for p, a := range l.byPerson {
		if a == account {
			l.byPerson[p] = 0
		}
	}
	return nil
}

type invitations struct {
	sent     []string
	contexts []context.Context
	err      error
}

func (i *invitations) Invite(ctx context.Context, u *domain.User, _ usecases.Compose) error {
	if u.Status != domain.StatusInvited {
		return usecases.ErrNotInvited
	}
	if i.err != nil {
		return i.err
	}
	i.sent = append(i.sent, u.Email)
	i.contexts = append(i.contexts, ctx)
	return nil
}

func memberFixture() (*directory, *usecases.MemberAccounts, personRecords, *links, *invitations, *[]corecontracts.AuditEvent) {
	d, manage, _ := fixture()
	records := personRecords{}
	l := &links{byPerson: map[string]uint{"p1": 0, "p2": 0}}
	inv := &invitations{}
	audits := &[]corecontracts.AuditEvent{}
	m := &usecases.MemberAccounts{Manage: manage, Users: memberUsers{d}, Roles: roleStore{d}, Records: records, Invitations: inv,
		Compose: func(context.Context) usecases.Compose { return func(string) (string, string) { return "", "" } },
		Allows: func(_ context.Context, user uint, permission string) (bool, error) {
			return user == 1 && (permission == corecontracts.MemberAccountsPermission || permission == corecontracts.MemberAccountLinkPermission), nil
		},
		Links: l, Audit: func(_ context.Context, e corecontracts.AuditEvent) { *audits = append(*audits, e) }}
	return d, m, records, l, inv, audits
}

func tenantCtx() context.Context {
	return scope.WithTenant(context.Background(), 7)
}

func TestInviteMemberChangesOnlyMailLocale(t *testing.T) {
	for _, locale := range []string{"", "fr"} {
		t.Run("locale="+locale, func(t *testing.T) {
			_, m, _, _, inv, _ := memberFixture()
			original := scope.Scope{Tenant: 7, Actor: scope.Actor{ID: 1, Kind: scope.User}, Correlation: "invitation-7", Causation: "account-request", Locale: "en", TimeZone: "Europe/London"}
			ctx, cancel := context.WithCancel(scope.With(t.Context(), original))
			defer cancel()
			var composed scope.Scope
			m.Compose = func(mailCtx context.Context) usecases.Compose {
				composed = scope.From(mailCtx)
				return func(string) (string, string) { return "subject", "body" }
			}
			result, err := m.InviteMember(ctx, corecontracts.MemberInvite{Email: "invitee@example.test", Name: "Invitee", Locale: locale, Actor: 1})
			if err != nil || !result.Sent || len(inv.contexts) != 1 {
				t.Fatalf("invitation = %+v, %v; delivery contexts = %d", result, err, len(inv.contexts))
			}
			want := original
			if locale != "" {
				want.Locale = locale
			}
			if got := scope.From(inv.contexts[0]); got != want || composed != want {
				t.Fatalf("delivery scope = %+v; composition scope = %+v; want %+v", got, composed, want)
			}
			if got := scope.From(ctx); got != original {
				t.Fatalf("invitation mutated caller scope: %+v", got)
			}
			cancel()
			if !errors.Is(inv.contexts[0].Err(), context.Canceled) {
				t.Fatal("invitation delivery lost caller cancellation")
			}
		})
	}
}

func TestInviteMemberCreatesInvitedLinkedAccountOnce(t *testing.T) {
	d, m, records, l, inv, audits := memberFixture()
	ctx := tenantCtx()
	in := corecontracts.MemberInvite{Email: " Ada@Example.test ", Name: "Ada Lovelace", Locale: "fr", PersonID: "p1", RoleKeys: []string{"viewer"}, Actor: 1}
	result, err := m.InviteMember(ctx, in)
	if err != nil || !result.Sent {
		t.Fatal(result, err)
	}
	id := result.AccountID
	u := d.hydrate(id)
	if u.Status != domain.StatusInvited || u.Email != "ada@example.test" || len(u.Roles) != 1 || u.Roles[0].Name != "viewer" || u.PasswordChangeRequired {
		t.Fatalf("account: %+v", u)
	}
	if l.byPerson["p1"] != id || records["p1"].UserID != id || len(inv.sent) != 1 || len(*audits) != 2 {
		t.Fatalf("link %v record %+v sent %v audits %d", l.byPerson, records["p1"], inv.sent, len(*audits))
	}
	// The same request again: same account, no second email.
	again, err := m.InviteMember(ctx, in)
	if err != nil || again.AccountID != id || again.Sent || len(inv.sent) != 1 {
		t.Fatalf("repeat: %+v %v sent %v", again, err, inv.sent)
	}
	// The same person with other details is a conflict.
	other := in
	other.RoleKeys = nil
	if _, err := m.InviteMember(ctx, other); !errors.Is(err, corecontracts.ErrMemberInviteConflict) {
		t.Fatalf("changed request: %v", err)
	}
}

func TestInviteMemberRepairsAMissingLink(t *testing.T) {
	_, m, _, l, inv, _ := memberFixture()
	ctx := tenantCtx()
	in := corecontracts.MemberInvite{Email: "ada@example.test", Name: "Ada", PersonID: "p1", Actor: 1}
	first, err := m.InviteMember(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	id := first.AccountID
	l.byPerson["p1"] = 0
	if again, err := m.InviteMember(ctx, in); err != nil || again.AccountID != id || l.byPerson["p1"] != id || len(inv.sent) != 1 {
		t.Fatalf("repair: %+v %v %v", again, err, l.byPerson)
	}
}

func TestInviteMemberRefusesATakenEmailAndNamesTheAccount(t *testing.T) {
	_, m, records, l, inv, _ := memberFixture()
	_, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "viewer@example.test", Name: "V", PersonID: "p1", Actor: 1})
	var taken *corecontracts.MemberEmailTakenError
	if !errors.Is(err, corecontracts.ErrMemberEmailTaken) || !errors.As(err, &taken) || taken.AccountID != 3 {
		t.Fatalf("taken: %v", err)
	}
	// Never linked silently.
	if l.byPerson["p1"] != 0 || len(records) != 0 || len(inv.sent) != 0 {
		t.Fatalf("side effects: %v %v %v", l.byPerson, records, inv.sent)
	}
}

func TestInviteMemberChecksPermissionRolesAndPerson(t *testing.T) {
	d, m, _, l, _, _ := memberFixture()
	ctx := tenantCtx()
	before := len(d.users)
	cases := []struct {
		name string
		ctx  context.Context
		in   corecontracts.MemberInvite
		want error
	}{
		{"no tenant", context.Background(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", Actor: 1}, corecontracts.ErrMemberInviteForbidden},
		{"no permission", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A", Actor: 3}, corecontracts.ErrMemberInviteForbidden},
		{"system actor", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A"}, corecontracts.ErrMemberInviteForbidden},
		{"role above the actor", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A", RoleKeys: []string{"bursar"}, Actor: 1}, corecontracts.ErrMemberInviteForbidden},
		{"unknown role", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A", RoleKeys: []string{"nobody"}, Actor: 1}, corecontracts.ErrMemberInviteInvalid},
		{"bad email", ctx, corecontracts.MemberInvite{Email: "not an email", Name: "A", Actor: 1}, corecontracts.ErrMemberInviteInvalid},
		{"no name", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: " ", Actor: 1}, corecontracts.ErrMemberInviteInvalid},
		{"unknown person", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A", PersonID: "nobody", Actor: 1}, corecontracts.ErrMemberPersonMissing},
	}
	l.byPerson["p2"] = 2 // already linked to another account
	cases = append(cases, struct {
		name string
		ctx  context.Context
		in   corecontracts.MemberInvite
		want error
	}{"linked person", ctx, corecontracts.MemberInvite{Email: "a@example.test", Name: "A", PersonID: "p2", Actor: 1}, corecontracts.ErrMemberPersonLinked})
	for _, c := range cases {
		if _, err := m.InviteMember(c.ctx, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if len(d.users) != before {
		t.Fatalf("refused invitations created accounts: %d → %d", before, len(d.users))
	}
}

func TestInviteMemberUndoesTheAccountWhenTheLinkIsRefused(t *testing.T) {
	d, m, records, l, _, _ := memberFixture()
	before := len(d.users)
	l.refuse = corecontracts.ErrMemberAccountLinked
	if _, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", PersonID: "p1", Actor: 1}); !errors.Is(err, corecontracts.ErrMemberAccountLinked) {
		t.Fatalf("refused link: %v", err)
	}
	if len(d.users) != before || len(records) != 0 {
		t.Fatalf("account kept: %d → %d", before, len(d.users))
	}
}

func TestInviteMemberWithoutLinksRefusesAPerson(t *testing.T) {
	_, m, _, _, _, _ := memberFixture()
	m.Links = nil
	if _, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", PersonID: "p1", Actor: 1}); !errors.Is(err, corecontracts.ErrMemberLinksUnavailable) {
		t.Fatalf("no links: %v", err)
	}
	if got, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", Actor: 1}); err != nil || got.AccountID == 0 {
		t.Fatalf("no person: %+v %v", got, err)
	}
}

func TestMemberAccountsReadsAndGrantableRoles(t *testing.T) {
	_, m, _, _, _, _ := memberFixture()
	ctx := tenantCtx()
	if a, ok, err := m.AccountOf(ctx, 3); err != nil || !ok || a.Email != "viewer@example.test" || a.Status != corecontracts.MemberAccountActive {
		t.Fatalf("AccountOf: %+v %v %v", a, ok, err)
	}
	if _, ok, err := m.AccountOf(ctx, 999); err != nil || ok {
		t.Fatalf("missing: %v %v", ok, err)
	}
	if a, ok, err := m.AccountByEmail(ctx, " VIEWER@example.test"); err != nil || !ok || a.ID != 3 {
		t.Fatalf("AccountByEmail: %+v %v %v", a, ok, err)
	}
	roles, err := m.GrantableRoles(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, r := range roles {
		keys[r.Key] = true
	}
	if !keys["viewer"] || !keys["user_admin"] || keys["bursar"] {
		t.Fatalf("grantable: %v", roles)
	}
}

// Review 2: a repeat is the same request only while the actor may still
// manage the recorded account and its email is unchanged.
func TestInviteMemberRepeatNeedsAManageableUnchangedAccount(t *testing.T) {
	d, m, _, _, _, _ := memberFixture()
	ctx := tenantCtx()
	in := corecontracts.MemberInvite{Email: "ada@example.test", Name: "Ada", PersonID: "p1", Actor: 1}
	first, err := m.InviteMember(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	d.users[first.AccountID].Email = "changed@example.test"
	if _, err := m.InviteMember(ctx, in); !errors.Is(err, corecontracts.ErrMemberInviteConflict) {
		t.Fatalf("changed email: %v", err)
	}
	d.users[first.AccountID].Email = "ada@example.test"
	d.userRoles[first.AccountID] = []uint{11} // now holds access the actor lacks
	if _, err := m.InviteMember(ctx, in); !errors.Is(err, corecontracts.ErrMemberInviteConflict) {
		t.Fatalf("account outside the actor's authority: %v", err)
	}
}

// Review 3: an email that cannot be sent keeps the account and its link,
// reports Sent=false and audits no invitation.
func TestInviteMemberKeepsTheAccountWhenTheEmailIsNotSent(t *testing.T) {
	for name, setup := range map[string]func(*usecases.MemberAccounts, *invitations){
		"no delivery": func(m *usecases.MemberAccounts, _ *invitations) {
			m.Ready = func(context.Context) bool { return false }
		},
		"limit reached": func(_ *usecases.MemberAccounts, i *invitations) { i.err = usecases.ErrTooManyRequests },
		"store failure": func(_ *usecases.MemberAccounts, i *invitations) { i.err = errors.New("tokens unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			d, m, records, l, inv, audits := memberFixture()
			setup(m, inv)
			got, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "ada@example.test", Name: "Ada", PersonID: "p1", Actor: 1})
			if err != nil || got.AccountID == 0 || got.Sent {
				t.Fatalf("result %+v %v", got, err)
			}
			if _, ok := d.users[got.AccountID]; !ok || l.byPerson["p1"] != got.AccountID || records["p1"].UserID != got.AccountID {
				t.Fatal("account or link rolled back")
			}
			for _, e := range *audits {
				if e.Action == "user.invited" {
					t.Fatal("an unsent invitation was audited as sent")
				}
			}
		})
	}
}

// Review 5: the invitation language is one of the configured locales.
func TestInviteMemberChecksTheLocale(t *testing.T) {
	_, m, _, _, _, _ := memberFixture()
	m.Locales = func(context.Context) []string { return []string{"en", "fr"} }
	if _, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", Locale: "de", Actor: 1}); !errors.Is(err, corecontracts.ErrMemberInviteInvalid) {
		t.Fatalf("unconfigured locale: %v", err)
	}
	if _, err := m.InviteMember(tenantCtx(), corecontracts.MemberInvite{Email: "a@example.test", Name: "A", Locale: "fr", Actor: 1}); err != nil {
		t.Fatalf("configured locale: %v", err)
	}
}

// Review 1: linking needs the link permission, an account inside the actor's
// authority, and never the actor's own account.
func TestCanManageAccount(t *testing.T) {
	_, m, _, _, _, _ := memberFixture()
	ctx := tenantCtx()
	for name, c := range map[string]struct {
		ctx            context.Context
		actor, account uint
		want           bool
	}{
		"manageable":            {ctx, 1, 3, true},
		"own account":           {ctx, 1, 1, false},
		"outside the authority": {ctx, 1, 2, false},
		"without permission":    {ctx, 3, 3, false},
		"unknown account":       {ctx, 1, 999, false},
		"no tenant":             {context.Background(), 1, 3, false},
	} {
		if got, err := m.CanManageAccount(c.ctx, c.actor, c.account); err != nil || got != c.want {
			t.Errorf("%s: %v %v, want %v", name, got, err, c.want)
		}
	}
}
