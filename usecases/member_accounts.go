package usecases

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	corecontracts "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// MemberAccounts implements the core MemberAccounts port for one tenant
// request: it creates invited accounts for people, through the same
// administration rules as the users page (ManageUsers.Create), and links
// them to their person through the core AccountPersonLinks port.
type MemberAccounts struct {
	Manage *ManageUsers
	Users  interface {
		Get(ctx context.Context, id uint) (*domain.User, error)
		FindByEmail(ctx context.Context, email string) (*domain.User, error)
		Delete(ctx context.Context, id uint) error
	}
	Roles       contracts.RoleRepository
	Records     contracts.PersonAccounts
	Invitations interface {
		Invite(context.Context, *domain.User, Compose) error
	}
	// Compose renders the invitation email in the context's language.
	Compose func(ctx context.Context) Compose
	// Allows checks a permission of an account (the core PermissionChecker).
	Allows func(ctx context.Context, userID uint, permission string) (bool, error)
	// Links is nil when no module links accounts to people.
	Links contracts.AccountPersonLinks
	// Audit records an Access event; nil records nothing.
	Audit func(ctx context.Context, event corecontracts.AuditEvent)
	// Ready reports whether invitation emails can be delivered (a mailer
	// with configured delivery); nil means yes.
	Ready func(ctx context.Context) bool
	// Locales lists the configured locales; nil, or an empty list, accepts any.
	Locales func(ctx context.Context) []string
}

var _ contracts.MemberAccounts = (*MemberAccounts)(nil)

type memberRequest struct {
	email, name, locale, roles string
	roleKeys                   []string
}

func cleanInvite(in contracts.MemberInvite) (memberRequest, error) {
	email := normalizeEmail(in.Email)
	if email == "" || len(email) > 254 {
		return memberRequest{}, contracts.ErrMemberInviteInvalid
	}
	if parsed, err := mail.ParseAddress(email); err != nil || parsed.Address != email {
		return memberRequest{}, contracts.ErrMemberInviteInvalid
	}
	name := coredomain.CleanName(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 200 {
		return memberRequest{}, contracts.ErrMemberInviteInvalid
	}
	locale := strings.ToLower(strings.TrimSpace(in.Locale))
	if len(locale) > 20 {
		return memberRequest{}, contracts.ErrMemberInviteInvalid
	}
	keys := contracts.ParseRoleKeys(strings.Join(in.RoleKeys, ","))
	return memberRequest{email: email, name: name, locale: locale, roles: strings.Join(keys, ","), roleKeys: keys}, nil
}

func (r memberRequest) same(record contracts.PersonAccount) bool {
	return r.email == record.Email && r.name == record.Name && r.locale == record.Locale && r.roles == record.RoleKeys
}

// InviteMember implements contracts.MemberAccounts.
func (m *MemberAccounts) InviteMember(ctx context.Context, in contracts.MemberInvite) (contracts.MemberInvitation, error) {
	none := contracts.MemberInvitation{}
	if scope.From(ctx).Tenant == 0 {
		return none, contracts.ErrMemberInviteForbidden
	}
	if in.Actor == 0 || m.Allows == nil {
		return none, contracts.ErrMemberInviteForbidden
	}
	allowed, err := m.Allows(ctx, in.Actor, contracts.MemberAccountsPermission)
	if err != nil {
		return none, err
	}
	if !allowed {
		return none, contracts.ErrMemberInviteForbidden
	}
	req, err := cleanInvite(in)
	if err != nil {
		return none, err
	}
	if req.locale != "" && m.Locales != nil {
		if locales := m.Locales(ctx); len(locales) > 0 && !slices.Contains(locales, req.locale) {
			return none, contracts.ErrMemberInviteInvalid
		}
	}
	person := strings.TrimSpace(in.PersonID)
	if person != "" {
		if m.Links == nil {
			return none, contracts.ErrMemberLinksUnavailable
		}
		record, found, err := m.Records.Find(ctx, person)
		if err != nil {
			return none, err
		}
		if found {
			if !req.same(record) {
				return none, contracts.ErrMemberInviteConflict
			}
			current, err := m.Users.Get(ctx, record.UserID)
			switch {
			case err == nil:
				// The same request again: only for an account the actor may
				// still manage and that still has the recorded email.
				if _, merr := m.Manage.Manageable(ctx, in.Actor, record.UserID); merr != nil || current.Email != record.Email {
					return none, contracts.ErrMemberInviteConflict
				}
				// Repair the link, send nothing.
				if err := m.Links.LinkAccount(ctx, contracts.AccountPersonLink{PersonID: person, AccountID: record.UserID, Actor: in.Actor}); err != nil {
					return none, err
				}
				return contracts.MemberInvitation{AccountID: record.UserID}, nil
			case !errors.Is(err, contracts.ErrUserNotFound):
				return none, err
			}
			// The account was deleted since: forget it and start again.
			if err := m.Records.Delete(ctx, person); err != nil {
				return none, err
			}
		}
		linked, err := m.Links.AccountOfPerson(ctx, person)
		if err != nil {
			return none, err
		}
		if linked != 0 {
			return none, contracts.ErrMemberPersonLinked
		}
	}
	if existing, err := m.Users.FindByEmail(ctx, req.email); err == nil && existing != nil {
		return none, &contracts.MemberEmailTakenError{Email: req.email, AccountID: existing.ID}
	} else if err != nil && !errors.Is(err, contracts.ErrUserNotFound) {
		return none, err
	}
	roleIDs, err := m.roleIDs(ctx, req.roleKeys)
	if err != nil {
		return none, err
	}
	user, _, err := m.Manage.Create(ctx, in.Actor, UserInput{Name: req.name, Email: req.email, Invite: true, RoleIDs: roleIDs})
	switch {
	case errors.Is(err, ErrPrivilegeEscalation):
		return none, contracts.ErrMemberInviteForbidden
	case errors.Is(err, ErrInvalidAccess):
		return none, contracts.ErrMemberInviteInvalid
	case errors.Is(err, ErrEmailAlreadyRegistered):
		existing, ferr := m.Users.FindByEmail(ctx, req.email)
		if ferr != nil {
			return none, contracts.ErrMemberEmailTaken
		}
		return none, &contracts.MemberEmailTakenError{Email: req.email, AccountID: existing.ID}
	case err != nil:
		return none, err
	}
	metadata := map[string]string{"source": "member_accounts"}
	if person != "" {
		metadata["person_id"] = person
		if err := m.Records.Save(ctx, contracts.PersonAccount{PersonID: person, UserID: user.ID, Email: req.email, Name: req.name, Locale: req.locale, RoleKeys: req.roles, CreatedBy: in.Actor}); err != nil {
			_ = m.Users.Delete(ctx, user.ID)
			return none, err
		}
		if err := m.Links.LinkAccount(ctx, contracts.AccountPersonLink{PersonID: person, AccountID: user.ID, Actor: in.Actor}); err != nil {
			// The person was linked elsewhere meanwhile: undo the account
			// and its record, so nothing is left half done.
			_ = m.Records.Delete(ctx, person)
			_ = m.Users.Delete(ctx, user.ID)
			return none, err
		}
	}
	m.audit(ctx, "user.created", user, metadata, []corecontracts.AuditChange{{Field: "name", After: user.Name}, {Field: "email", After: user.Email}, {Field: "status", After: user.Status}, {Field: "roles", After: req.roles}})
	// The account and its link stay whatever happens to the email: it can
	// be resent from the users page. "invited" is audited only when the
	// email was handed to a configured delivery.
	result := contracts.MemberInvitation{AccountID: user.ID}
	if m.Ready != nil && !m.Ready(ctx) {
		return result, nil
	}
	mailCtx := ctx
	if req.locale != "" {
		mailScope := scope.From(ctx)
		mailScope.Locale = req.locale
		mailCtx = scope.With(ctx, mailScope)
	}
	if err := m.Invitations.Invite(mailCtx, user, m.Compose(mailCtx)); err != nil {
		return result, nil
	}
	result.Sent = true
	m.audit(ctx, "user.invited", user, metadata, nil)
	return result, nil
}

// CanManageAccount implements contracts.MemberAccounts: the actor holds
// MemberAccountLinkPermission, the account is inside the actor's authority
// and it is not the actor's own.
func (m *MemberAccounts) CanManageAccount(ctx context.Context, actor, accountID uint) (bool, error) {
	if scope.From(ctx).Tenant == 0 || actor == 0 || accountID == 0 || actor == accountID || m.Allows == nil {
		return false, nil
	}
	allowed, err := m.Allows(ctx, actor, contracts.MemberAccountLinkPermission)
	if err != nil || !allowed {
		return false, err
	}
	_, err = m.Manage.Manageable(ctx, actor, accountID)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrProtectedAccess), errors.Is(err, contracts.ErrUserNotFound):
		return false, nil
	}
	return false, err
}

func (m *MemberAccounts) roleIDs(ctx context.Context, keys []string) ([]uint, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	summaries, err := m.Roles.List(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]uint{}
	for _, s := range summaries {
		byName[strings.ToLower(s.Name)] = s.ID
	}
	ids := make([]uint, 0, len(keys))
	for _, key := range keys {
		id, ok := byName[key]
		if !ok {
			return nil, contracts.ErrMemberInviteInvalid
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (m *MemberAccounts) audit(ctx context.Context, action string, user *domain.User, metadata map[string]string, changes []corecontracts.AuditChange) {
	if m.Audit == nil {
		return
	}
	m.Audit(ctx, corecontracts.AuditEvent{Type: "access." + action, Module: "access", Action: action, Outcome: corecontracts.AuditSuccess,
		SubjectKind: "user", SubjectID: strconv.FormatUint(uint64(user.ID), 10), SubjectLabel: user.Name, Changes: changes, Metadata: metadata})
}

func memberAccount(u *domain.User) contracts.MemberAccount {
	status := u.Status
	if status == "" {
		status = domain.StatusActive
	}
	return contracts.MemberAccount{ID: u.ID, Name: u.Name, Email: u.Email, Status: status}
}

// AccountOf implements contracts.MemberAccounts.
func (m *MemberAccounts) AccountOf(ctx context.Context, id uint) (contracts.MemberAccount, bool, error) {
	if id == 0 {
		return contracts.MemberAccount{}, false, nil
	}
	u, err := m.Users.Get(ctx, id)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return contracts.MemberAccount{}, false, nil
	}
	if err != nil {
		return contracts.MemberAccount{}, false, err
	}
	return memberAccount(u), true, nil
}

// AccountByEmail implements contracts.MemberAccounts.
func (m *MemberAccounts) AccountByEmail(ctx context.Context, email string) (contracts.MemberAccount, bool, error) {
	email = normalizeEmail(email)
	if email == "" {
		return contracts.MemberAccount{}, false, nil
	}
	u, err := m.Users.FindByEmail(ctx, email)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return contracts.MemberAccount{}, false, nil
	}
	if err != nil {
		return contracts.MemberAccount{}, false, err
	}
	return memberAccount(u), true, nil
}

// GrantableRoles implements contracts.MemberAccounts: the roles actor
// may give, by the administration rules.
func (m *MemberAccounts) GrantableRoles(ctx context.Context, actor uint) ([]contracts.MemberRole, error) {
	g, err := m.Manage.Grantable(ctx, actor)
	if err != nil {
		return nil, err
	}
	out := []contracts.MemberRole{}
	for _, r := range g.Roles {
		if !r.Allowed {
			continue
		}
		label := r.DisplayName
		if label == "" {
			label = r.Name
		}
		out = append(out, contracts.MemberRole{Key: r.Name, Label: label, Description: r.Description})
	}
	return out, nil
}
