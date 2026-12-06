package usecases

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

type External struct {
	Store      contracts.ExternalStore
	Users      contracts.UserRepository
	RolesStore contracts.RoleRepository
	Session    contracts.Session
	Checker    contracts.AccountPermissions
	Login      *Login
	Hold       func(context.Context, uint) error
	Enrolment  contracts.EnrolmentAuthorization
}

func ValidateExternal(ctx context.Context, id contracts.VerifiedExternalIdentity, p contracts.ExternalProviderPolicy) (bool, error) {
	tenant := scope.From(ctx).Tenant != 0
	if !utf8.ValidString(p.ProviderLabel) || utf8.RuneCountInString(p.ProviderLabel) > 120 || len(p.ProviderID) < 1 || len(p.ProviderID) > 64 || strings.TrimSpace(p.ProviderID) != p.ProviderID || len(id.Subject) < 1 || len(id.Subject) > 255 || strings.TrimSpace(id.Subject) == "" || strings.ContainsAny(id.Subject, "\x00\r\n") || (!tenant && (p.CreateAccounts || p.DefaultRoleID != 0)) || (p.CreateAccounts && p.DefaultRoleID == 0) {
		return false, contracts.ErrExternalIdentity
	}
	for _, c := range p.ProviderID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false, contracts.ErrExternalIdentity
		}
	}
	return ValidExternalFirstLink(id, p), nil
}
func ValidExternalFirstLink(id contracts.VerifiedExternalIdentity, p contracts.ExternalProviderPolicy) bool {
	email := strings.ToLower(strings.TrimSpace(id.Email))
	a, e := mail.ParseAddress(email)
	if !id.EmailVerified || e != nil || a.Address != email || len(email) > 254 {
		return false
	}
	at := strings.LastIndex(email, "@")
	if at < 1 {
		return false
	}
	for _, d := range p.AllowedDomains {
		if strings.ToLower(strings.TrimSpace(d)) == email[at+1:] {
			return true
		}
	}
	return false
}
func (s *External) SignIn(ctx context.Context, id contracts.VerifiedExternalIdentity, p contracts.ExternalProviderPolicy) (contracts.ExternalSignIn, error) {
	first, e := ValidateExternal(ctx, id, p)
	if e != nil {
		return contracts.ExternalSignIn{}, e
	}
	if scope.From(ctx).Actor.Kind == scope.Support {
		return contracts.ExternalSignIn{}, contracts.ErrExternalIdentity
	}
	result, e := s.Store.Resolve(ctx, id, p, first)
	if e != nil {
		return result, e
	}
	u, e := s.Users.FindByID(ctx, result.UserID)
	if e != nil {
		return contracts.ExternalSignIn{}, e
	}
	if !u.Active() {
		return contracts.ExternalSignIn{}, contracts.ErrExternalIdentity
	}
	if u.TwoFactorAt != nil {
		if e = s.Hold(ctx, u.ID); e != nil {
			return contracts.ExternalSignIn{}, e
		}
		result.PendingMFA = true
		return result, nil
	}
	e = s.Login.Complete(ctx, u)
	if e == nil && s.Enrolment != nil {
		e = s.Enrolment.Remember(ctx, u)
	}
	return result, e
}
func (s *External) actor(ctx context.Context, ability string) (uint, error) {
	id, e := s.Session.UserID(ctx)
	if e != nil || id == 0 || scope.From(ctx).Actor.Kind == scope.Support {
		return 0, contracts.ErrExternalIdentity
	}
	if ability != "" {
		ok, e := s.Checker.Allows(ctx, id, ability)
		if e != nil {
			return 0, e
		}
		if !ok {
			return 0, contracts.ErrExternalIdentity
		}
	}
	return id, nil
}
func (s *External) Links(ctx context.Context, user uint) ([]contracts.ExternalLink, error) {
	actor, e := s.actor(ctx, "")
	if e != nil {
		return nil, e
	}
	if user == 0 {
		user = actor
	}
	if user != actor {
		if _, e = s.actor(ctx, "access.users.view"); e != nil {
			return nil, e
		}
	}
	return s.Store.Links(ctx, user)
}
func (s *External) Unlink(ctx context.Context, provider, subject string) error {
	actor, e := s.actor(ctx, "")
	if e != nil {
		return e
	}
	p, e := s.Policy(ctx)
	if e != nil {
		return e
	}
	return s.Store.Unlink(ctx, actor, provider, subject, p.Required && p.BreakGlassUserID != actor)
}

// jitAuthority: a just-in-time provider gives every new account its default
// role, so choosing that role is granting it. The actor must manage SSO, be
// allowed to create accounts and hold every permission of the role (Access's
// no-escalation rule for role assignment).
func (s *External) jitAuthority(ctx context.Context) (*authority, error) {
	actor, e := s.actor(ctx, "sso.providers.manage")
	if e != nil {
		return nil, e
	}
	if _, e = s.actor(ctx, "access.users.create"); e != nil {
		return nil, e
	}
	directory, ok := s.Users.(contracts.UserDirectory)
	if !ok {
		return nil, contracts.ErrExternalIdentity
	}
	return loadAuthority(ctx, directory, actor)
}

// Roles lists the roles the actor may choose as a JIT default role: none when
// the actor may not create accounts. Raw role identity is retained so adapters
// can resolve trusted display labels without changing authorization data.
func (s *External) Roles(ctx context.Context) ([]domain.Role, error) {
	if scope.From(ctx).Tenant == 0 {
		return nil, contracts.ErrExternalIdentity
	}
	if _, e := s.actor(ctx, "sso.providers.manage"); e != nil {
		return nil, e
	}
	out := []domain.Role{}
	a, e := s.jitAuthority(ctx)
	if errors.Is(e, contracts.ErrExternalIdentity) {
		return out, nil
	}
	if e != nil {
		return nil, e
	}
	rows, e := s.RolesStore.List(ctx)
	if e != nil {
		return nil, e
	}
	for _, r := range rows {
		if a.covers(r.Permissions) {
			out = append(out, r.Role)
		}
	}
	return out, nil
}

// ValidateRole accepts a JIT default role only from an actor allowed to grant it.
func (s *External) ValidateRole(ctx context.Context, id uint) error {
	if scope.From(ctx).Tenant == 0 || id == 0 {
		return contracts.ErrExternalIdentity
	}
	a, e := s.jitAuthority(ctx)
	if e != nil {
		return e
	}
	r, e := s.RolesStore.Get(ctx, id)
	if e != nil {
		return e
	}
	if r == nil || !a.covers(r.Permissions) {
		return contracts.ErrExternalIdentity
	}
	return nil
}
func (s *External) Policy(ctx context.Context) (contracts.SSOPolicy, error) {
	return s.Store.Policy(ctx)
}
func (s *External) ConfigurePolicy(ctx context.Context, p contracts.SSOPolicy, enabled int) error {
	if scope.From(ctx).Tenant == 0 {
		return contracts.ErrExternalIdentity
	}
	if _, e := s.actor(ctx, "sso.providers.manage"); e != nil {
		return e
	}
	if p.Required {
		if enabled < 1 || p.BreakGlassUserID == 0 {
			return contracts.ErrExternalIdentity
		}
		u, e := s.Users.FindByID(ctx, p.BreakGlassUserID)
		if e != nil {
			return e
		}
		if !u.Active() || !u.HasLocalCredential() {
			return contracts.ErrExternalIdentity
		}
		ok, e := s.Checker.Allows(ctx, u.ID, "sso.providers.manage")
		if e != nil {
			return e
		}
		if !ok {
			return contracts.ErrExternalIdentity
		}
	}
	return s.Store.SavePolicy(ctx, p)
}
func (s *External) CheckProviderDisable(ctx context.Context, remaining int) error {
	p, e := s.Policy(ctx)
	if e != nil {
		return e
	}
	if p.Required && remaining < 1 {
		return contracts.ErrSSORequired
	}
	return nil
}
func (s *External) ExportLinks(ctx context.Context, user uint) ([]contracts.ExternalLink, error) {
	return s.Store.Links(ctx, user)
}
func (s *External) EraseLinks(ctx context.Context, user uint) error { return s.Store.Erase(ctx, user) }

// BreakGlassAccounts returns bounded active explicit administrators plus the
// selected account, even if it falls outside the first page.
func (s *External) BreakGlassAccounts(ctx context.Context) ([]contracts.ExternalAccount, error) {
	if scope.From(ctx).Tenant == 0 {
		return nil, contracts.ErrExternalIdentity
	}
	if _, e := s.actor(ctx, "sso.providers.manage"); e != nil {
		return nil, e
	}
	directory, ok := s.Users.(contracts.UserDirectory)
	if !ok {
		return nil, contracts.ErrExternalIdentity
	}
	page, e := directory.Search(ctx, contracts.UserQuery{Status: "active", Page: 1, PerPage: 500})
	if e != nil {
		return nil, e
	}
	p, e := s.Policy(ctx)
	if e != nil {
		return nil, e
	}
	seen := map[uint]bool{}
	out := []contracts.ExternalAccount{}
	add := func(id uint) error {
		if id == 0 || seen[id] {
			return nil
		}
		seen[id] = true
		u, e := s.Users.FindByID(ctx, id)
		if e != nil {
			return e
		}
		if !u.Active() || !u.HasLocalCredential() {
			return nil
		}
		allowed, e := s.Checker.Allows(ctx, id, "sso.providers.manage")
		if e != nil {
			return e
		}
		if allowed {
			out = append(out, contracts.ExternalAccount{ID: id, Name: u.Name, Email: u.Email})
		}
		return nil
	}
	for _, u := range page.Users {
		if e := add(u.ID); e != nil {
			return nil, e
		}
	}
	if e := add(p.BreakGlassUserID); e != nil {
		return nil, e
	}
	return out, nil
}
