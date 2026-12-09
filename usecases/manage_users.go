package usecases

import (
	"context"
	"errors"
	"strings"

	coredomain "github.com/gorazana/core/domain"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

const (
	DefaultPerPage = 25
	// ExportLimit bounds one CSV export so a request cannot stream an unbounded directory.
	ExportLimit = 5000
)

// PerPageOptions are the page sizes offered by the user directory.
var PerPageOptions = []int{10, 25, 50, 100}

// UserInput carries validated administration form values. Administrators
// never choose, see or know another person's password: every new account is
// invited and its owner chooses one through a one-time link (ADR-23 R62).
type UserInput struct {
	Name  string
	Email string
	// Status is "active" or "inactive"; empty keeps the current status. A
	// new account is always invited.
	Status        string
	RoleIDs       []uint
	PermissionIDs []uint
}

// ManageUsers implements user administration for an explicit actor.
type ManageUsers struct {
	users       contracts.UserDirectory
	roles       contracts.RoleRepository
	permissions contracts.PermissionRepository
	passwords   contracts.PasswordHasher
}

func NewManageUsers(users contracts.UserDirectory, roles contracts.RoleRepository, permissions contracts.PermissionRepository, passwords contracts.PasswordHasher) *ManageUsers {
	return &ManageUsers{users: users, roles: roles, permissions: permissions, passwords: passwords}
}

func (m *ManageUsers) List(ctx context.Context, query contracts.UserQuery) (contracts.UserPage, error) {
	query = NormalizeUserQuery(query)
	return m.users.Search(ctx, query)
}

// Export returns every account matching the filters, up to ExportLimit.
func (m *ManageUsers) Export(ctx context.Context, query contracts.UserQuery) ([]domain.User, error) {
	query = NormalizeUserQuery(query)
	query.Page, query.PerPage = 1, ExportLimit
	page, err := m.users.Search(ctx, query)
	return page.Users, err
}

// NormalizeUserQuery clamps paging and drops unknown sort and status values.
func NormalizeUserQuery(query contracts.UserQuery) contracts.UserQuery {
	query.Search = strings.TrimSpace(query.Search)
	if query.Page < 1 {
		query.Page = 1
	}
	valid := false
	for _, option := range PerPageOptions {
		valid = valid || option == query.PerPage
	}
	if !valid {
		query.PerPage = DefaultPerPage
	}
	switch query.Sort {
	case contracts.SortName, contracts.SortNameDesc, contracts.SortEmail, contracts.SortLastActive, contracts.SortNewest:
	default:
		query.Sort = contracts.DefaultUserSort
	}
	if !domain.ValidStatus(query.Status) {
		query.Status = ""
	}
	return query
}

func (m *ManageUsers) Get(ctx context.Context, id uint) (*domain.User, error) {
	return m.users.Get(ctx, id)
}

// Grantable reports which roles and permissions the actor may assign.
func (m *ManageUsers) Grantable(ctx context.Context, actorID uint) (Grantable, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return Grantable{}, err
	}
	return grantable(ctx, a, m.roles, m.permissions)
}

// CanManage reports whether the actor may edit, reset or delete the target.
func (m *ManageUsers) CanManage(ctx context.Context, actorID uint, target *domain.User) (bool, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return false, err
	}
	return a.covers(target.EffectivePermissions()), nil
}

// Create adds an invited account: its password is the hash of a discarded
// random secret, so nobody can sign in until its owner redeems an
// invitation link (Recovery.IssueInvite) and chooses one.
func (m *ManageUsers) Create(ctx context.Context, actorID uint, input UserInput) (*domain.User, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return nil, err
	}
	access, err := checkAccess(ctx, a, m.roles, m.permissions, contracts.UserAccess{RoleIDs: input.RoleIDs, PermissionIDs: input.PermissionIDs})
	if err != nil {
		return nil, err
	}
	email := normalizeEmail(input.Email)
	taken, err := m.users.EmailTaken(ctx, email, 0)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrEmailAlreadyRegistered
	}
	secret, err := randomText(32)
	if err != nil {
		return nil, err
	}
	hash, err := m.passwords.Make(secret)
	if err != nil {
		return nil, err
	}
	user := &domain.User{Name: coredomain.CleanName(input.Name), Email: email, PasswordHash: hash, Status: domain.StatusInvited}
	user.CreatedBy = &actorID
	user.UpdatedBy = &actorID
	if err := m.users.CreateWithAccess(ctx, user, access); err != nil {
		return nil, err
	}
	return m.users.Get(ctx, user.ID)
}

// Update saves profile fields and replaces the user's roles and direct permissions.
func (m *ManageUsers) Update(ctx context.Context, actorID, id uint, input UserInput) (*domain.User, error) {
	a, target, err := m.authorizeTarget(ctx, actorID, id)
	if err != nil {
		return nil, err
	}
	if input.Status != "" {
		if !domain.ValidStatus(input.Status) {
			return nil, ErrInvalidAccess
		}
		if id == actorID && input.Status == domain.StatusInactive {
			return nil, ErrSelfDeactivate
		}
		target.Status = input.Status
	}
	access, err := checkAccess(ctx, a, m.roles, m.permissions, contracts.UserAccess{RoleIDs: input.RoleIDs, PermissionIDs: input.PermissionIDs})
	if err != nil {
		return nil, err
	}
	email := normalizeEmail(input.Email)
	taken, err := m.users.EmailTaken(ctx, email, id)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrEmailAlreadyRegistered
	}
	target.Name = coredomain.CleanName(input.Name)
	target.Email = email
	target.UpdatedBy = &actorID
	if err := m.users.UpdateWithAccess(ctx, target, access); err != nil {
		return nil, err
	}
	return m.users.Get(ctx, id)
}

// LinkActor is who manages another account's link (ADR-23 R62.4): an
// account of the realm (Account), or a support session (Account 0), whose
// authority is only its session's grants (Holds), never an account's.
type LinkActor struct {
	Account uint
	// Holds answers for a support session; nil for an account.
	Holds func(ctx context.Context, permission string) (bool, error)
}

// ErrSelfLink refuses a link an administrator would issue for their own
// account: the account page and "Forgot password?" serve oneself.
var ErrSelfLink = errors.New("you cannot send yourself an account link")

// linkTarget loads id for a link action of actor: never oneself; within the
// actor's authority (it covers the target's effective permissions); an
// owner-standing target only by an owner, and never by a support session.
func (m *ManageUsers) linkTarget(ctx context.Context, actor LinkActor, id uint) (*domain.User, error) {
	if actor.Account != 0 && actor.Account == id {
		return nil, ErrSelfLink
	}
	if actor.Account == 0 {
		if actor.Holds == nil {
			return nil, ErrProtectedAccess
		}
		target, err := m.users.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if ownerStanding(target) {
			return nil, ErrProtectedAccess
		}
		for _, permission := range target.EffectivePermissions() {
			held, err := actor.Holds(ctx, permission.Name)
			if err != nil {
				return nil, err
			}
			if !held {
				return nil, ErrProtectedAccess
			}
		}
		return target, nil
	}
	a, target, err := m.authorizeTarget(ctx, actor.Account, id)
	if err != nil {
		return nil, err
	}
	if ownerStanding(target) && !ownerStanding(a.actor) {
		return nil, ErrProtectedAccess
	}
	return target, nil
}

// ownerStanding reports a tenant owner (the owner role, ADR-23 R43).
func ownerStanding(user *domain.User) bool {
	for _, role := range user.Roles {
		if role.Name == OwnerRoleName {
			return true
		}
	}
	return false
}

// OwnerRoleName is the machine name of a tenant's owner role
// (repositories.OwnerRole).
const OwnerRoleName = "owner"

// ResetLink sends another account a password reset link (ADR-23 R62.4):
// Recovery.IssueReset with ShowAndMail. The link is returned once for the
// administrator to show; the person chooses their own password and every
// session of the account ends when they do.
func (m *ManageUsers) ResetLink(ctx context.Context, actor LinkActor, id uint, recovery *Recovery) (*domain.User, Link, error) {
	target, err := m.linkTarget(ctx, actor, id)
	if err != nil {
		return nil, Link{}, err
	}
	link, err := recovery.IssueReset(ctx, target, ShowAndMail)
	return target, link, err
}

// CancelResetLink withdraws another account's pending reset links.
func (m *ManageUsers) CancelResetLink(ctx context.Context, actor LinkActor, id uint, recovery *Recovery) (*domain.User, bool, error) {
	target, err := m.linkTarget(ctx, actor, id)
	if err != nil {
		return nil, false, err
	}
	revoked, err := recovery.RevokeLinks(ctx, target, contracts.TokenReset, nil)
	return target, revoked, err
}

// InvitationLink issues a new invitation link for an invited account
// (every earlier one stops working), returned once.
func (m *ManageUsers) InvitationLink(ctx context.Context, actor LinkActor, id uint, recovery *Recovery) (*domain.User, Link, error) {
	target, err := m.linkTarget(ctx, actor, id)
	if err != nil {
		return nil, Link{}, err
	}
	link, err := recovery.IssueInvite(ctx, target, ShowAndMail)
	return target, link, err
}

// WithdrawInvitation withdraws a pending invitation: its links stop working
// and the invited account is deleted with its grants.
func (m *ManageUsers) WithdrawInvitation(ctx context.Context, actor LinkActor, id uint, recovery *Recovery) (*domain.User, error) {
	target, err := m.linkTarget(ctx, actor, id)
	if err != nil {
		return nil, err
	}
	if target.Status != domain.StatusInvited {
		return nil, ErrNotInvited
	}
	_, err = recovery.RevokeLinks(ctx, target, contracts.TokenInvite, m.users.Delete)
	return target, err
}

func (m *ManageUsers) Delete(ctx context.Context, actorID, id uint) error {
	if actorID == id {
		return ErrSelfDelete
	}
	if _, _, err := m.authorizeTarget(ctx, actorID, id); err != nil {
		return err
	}
	return m.users.Delete(ctx, id)
}

// SetStatus activates or deactivates accounts. Every target must be within the
// actor's authority, and nobody deactivates their own account.
func (m *ManageUsers) SetStatus(ctx context.Context, actorID uint, ids []uint, status string) (int, error) {
	if !domain.ValidStatus(status) {
		return 0, ErrInvalidAccess
	}
	ids = unique(ids)
	if len(ids) == 0 {
		return 0, ErrNoSelection
	}
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if id == actorID && status == domain.StatusInactive {
			return 0, ErrSelfDeactivate
		}
	}
	if err := m.authorizeTargets(ctx, a, ids); err != nil {
		return 0, err
	}
	return len(ids), m.users.SetStatus(ctx, ids, status, actorID)
}

// AssignRole adds one role to several accounts. The actor must be able to
// grant the role and to manage every target.
func (m *ManageUsers) AssignRole(ctx context.Context, actorID uint, ids []uint, roleID uint) (int, error) {
	ids = unique(ids)
	if len(ids) == 0 {
		return 0, ErrNoSelection
	}
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return 0, err
	}
	if _, err := checkAccess(ctx, a, m.roles, m.permissions, contracts.UserAccess{RoleIDs: []uint{roleID}}); err != nil {
		return 0, err
	}
	if err := m.authorizeTargets(ctx, a, ids); err != nil {
		return 0, err
	}
	return len(ids), m.users.AddRole(ctx, ids, roleID)
}

// authorizeTargets loads every target in one batch; the actor must cover each
// target's effective access, and every id must exist.
func (m *ManageUsers) authorizeTargets(ctx context.Context, a *authority, ids []uint) error {
	targets, err := m.users.GetMany(ctx, ids)
	if err != nil {
		return err
	}
	if len(targets) != len(ids) {
		return contracts.ErrUserNotFound
	}
	for i := range targets {
		if !a.covers(targets[i].EffectivePermissions()) {
			return ErrProtectedAccess
		}
	}
	return nil
}

func (m *ManageUsers) authorizeTarget(ctx context.Context, actorID, id uint) (*authority, *domain.User, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return nil, nil, err
	}
	target, err := m.users.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if !a.covers(target.EffectivePermissions()) {
		return nil, nil, ErrProtectedAccess
	}
	return a, target, nil
}

// Manageable returns an account the actor may manage.
func (m *ManageUsers) Manageable(ctx context.Context, actorID, id uint) (*domain.User, error) {
	_, target, err := m.authorizeTarget(ctx, actorID, id)
	return target, err
}

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Pending lists the realm's pending links of purpose (contracts.TokenInvite
// or TokenReset), without their secrets.
func (m *ManageUsers) Pending(ctx context.Context, recovery *Recovery, purpose string) ([]PendingLink, error) {
	return recovery.Pending(ctx, purpose, m.users.GetMany)
}
