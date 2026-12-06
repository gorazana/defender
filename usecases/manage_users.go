package usecases

import (
	"context"
	"crypto/rand"
	"io"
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
// never choose another person's password: a new account receives a generated
// temporary password (PWD-01) unless it is invited.
type UserInput struct {
	Name  string
	Email string
	// Status is "active" or "inactive"; empty keeps the current status
	// (new accounts start active).
	Status string
	// Invite creates the account without a password: its owner accepts an
	// emailed invitation and chooses one.
	Invite        bool
	RoleIDs       []uint
	PermissionIDs []uint
}

// ManageUsers implements user administration for an explicit actor.
type ManageUsers struct {
	users       contracts.UserDirectory
	roles       contracts.RoleRepository
	permissions contracts.PermissionRepository
	passwords   contracts.PasswordHasher
	// Random is the source of generated temporary passwords; nil uses
	// crypto/rand. Tests inject a deterministic reader.
	Random io.Reader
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

// Create adds an account. Unless it is invited, the account receives a
// generated temporary password, returned once for the administrator to share,
// and its owner must choose their own password when they first sign in.
func (m *ManageUsers) Create(ctx context.Context, actorID uint, input UserInput) (*domain.User, string, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return nil, "", err
	}
	access, err := checkAccess(ctx, a, m.roles, m.permissions, contracts.UserAccess{RoleIDs: input.RoleIDs, PermissionIDs: input.PermissionIDs})
	if err != nil {
		return nil, "", err
	}
	email := normalizeEmail(input.Email)
	taken, err := m.users.EmailTaken(ctx, email, 0)
	if err != nil {
		return nil, "", err
	}
	if taken {
		return nil, "", ErrEmailAlreadyRegistered
	}
	var password, temporary string
	if input.Invite {
		// Unusable until the invitation is accepted: the secret is discarded.
		if password, err = randomText(32); err != nil {
			return nil, "", err
		}
	} else {
		if temporary, err = domain.GenerateTemporaryPassword(m.random()); err != nil {
			return nil, "", err
		}
		password = temporary
	}
	hash, err := m.passwords.Make(password)
	if err != nil {
		return nil, "", err
	}
	status := domain.StatusActive
	if input.Invite {
		status = domain.StatusInvited
	} else if input.Status != "" {
		if !domain.ValidStatus(input.Status) {
			return nil, "", ErrInvalidAccess
		}
		status = input.Status
	}
	user := &domain.User{Name: coredomain.CleanName(input.Name), Email: email, PasswordHash: hash, Status: status, PasswordChangeRequired: !input.Invite}
	user.CreatedBy = &actorID
	user.UpdatedBy = &actorID
	if err := m.users.CreateWithAccess(ctx, user, access); err != nil {
		return nil, "", err
	}
	created, err := m.users.Get(ctx, user.ID)
	if err != nil {
		return nil, "", err
	}
	return created, temporary, nil
}

func (m *ManageUsers) random() io.Reader {
	if m.Random != nil {
		return m.Random
	}
	return rand.Reader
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

// ResetPassword gives another user a generated temporary password, returned
// once for the administrator to share. The new hash rotates the account's
// credential stamp, which ends every session it holds; the person must choose
// their own password when they next sign in. Nobody resets their own
// password here (the account page asks for the current one).
func (m *ManageUsers) ResetPassword(ctx context.Context, actorID, id uint) (*domain.User, string, error) {
	if actorID == id {
		return nil, "", ErrProtectedAccess
	}
	_, target, err := m.authorizeTarget(ctx, actorID, id)
	if err != nil {
		return nil, "", err
	}
	temporary, err := domain.GenerateTemporaryPassword(m.random())
	if err != nil {
		return nil, "", err
	}
	hash, err := m.passwords.Make(temporary)
	if err != nil {
		return nil, "", err
	}
	if err := m.users.UpdatePassword(ctx, id, hash, actorID, true); err != nil {
		return nil, "", err
	}
	target.PasswordChangeRequired = true
	return target, temporary, nil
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

// Invitable returns an invited account the actor may manage.
func (m *ManageUsers) Invitable(ctx context.Context, actorID, id uint) (*domain.User, error) {
	_, target, err := m.authorizeTarget(ctx, actorID, id)
	if err != nil {
		return nil, err
	}
	if target.Status != domain.StatusInvited {
		return nil, ErrNotInvited
	}
	return target, nil
}

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }
