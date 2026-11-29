package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type MemberPermissions struct{ *memberDatabase }

var _ contracts.PermissionRepository = (*MemberPermissions)(nil)

func (p *MemberPermissions) All(ctx context.Context) ([]domain.Permission, error) {
	p, scopeErr := p.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	return p.all(p.db)
}
func (p *MemberPermissions) all(t coredatabase.TenantDB) ([]domain.Permission, error) {
	var rows []entities.MemberPermission
	if err := t.Model(&entities.MemberPermission{}).Order("module, name").Find(&rows); err != nil {
		return nil, err
	}
	return mappers.MemberPermissionsToDomain(rows), nil
}

// some reads only the given permissions, in the order of all; no IDs read
// nothing.
func (p *MemberPermissions) some(t coredatabase.TenantDB, ids []uint) ([]domain.Permission, error) {
	if len(ids) == 0 {
		return []domain.Permission{}, nil
	}
	var rows []entities.MemberPermission
	if err := t.Model(&entities.MemberPermission{}).WhereIn("id", anyIDs(ids)).Order("module, name").Find(&rows); err != nil {
		return nil, err
	}
	return mappers.MemberPermissionsToDomain(rows), nil
}
func (p *MemberPermissions) Count(ctx context.Context) (int64, error) {
	p, scopeErr := p.at(ctx)
	if scopeErr != nil {
		return 0, scopeErr
	}
	return p.db.Model(&entities.MemberPermission{}).Count()
}
func (p *MemberPermissions) FindByIDs(ctx context.Context, ids []uint) ([]domain.Permission, error) {
	p, scopeErr := p.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	all, err := p.All(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[uint]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	out := []domain.Permission{}
	for _, permission := range all {
		if wanted[permission.ID] {
			out = append(out, permission)
		}
	}
	return out, nil
}

type permissionCount struct {
	PermissionID uint  `gorm:"column:permission_id"`
	Total        int64 `gorm:"column:total"`
}

func (p *MemberPermissions) List(ctx context.Context) ([]contracts.PermissionSummary, error) {
	p, scopeErr := p.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	all, err := p.All(ctx)
	if err != nil {
		return nil, err
	}
	allRoles, err := (&MemberRoles{p.memberDatabase}).List(ctx)
	if err != nil {
		return nil, err
	}
	// One grouped count for every permission's direct grants, joined to users
	// so dangling rows never count.
	pu, u := p.db.Name("member_permission_user"), p.db.Name("member_users")
	var counts []permissionCount
	if err := p.db.Table("member_permission_user").
		Join("JOIN "+u+" ON "+u+".tenant_id = "+pu+".tenant_id AND "+u+".id = "+pu+".user_id").
		Select(pu+".permission_id AS permission_id", "COUNT(*) AS total").Group(pu + ".permission_id").Scan(&counts); err != nil {
		return nil, err
	}
	direct := map[uint]int64{}
	for _, count := range counts {
		direct[count.PermissionID] = count.Total
	}
	out := make([]contracts.PermissionSummary, 0, len(all))
	for _, permission := range all {
		s := contracts.PermissionSummary{Permission: permission, Roles: []domain.Role{}, DirectUsers: direct[permission.ID]}
		for _, role := range allRoles {
			for _, grant := range role.Permissions {
				if grant.ID == permission.ID {
					s.Roles = append(s.Roles, role.Role)
					break
				}
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// EnsureMemberCatalogue is an explicit provisioning write, never invoked by a
// read or login. Only auth-owned tenant abilities are accepted.
func EnsureMemberCatalogue(ctx context.Context, definitions []corecontracts.PermissionDefinition) error {
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return err
	}
	return ensureMemberCatalogue(db, definitions)
}

// accessTenantPermission reports an Access permission that a tenant store may hold.
func accessTenantPermission(d corecontracts.PermissionDefinition) bool {
	_, rest, _ := strings.Cut(d.Name, ".")
	resource, _, _ := strings.Cut(rest, ".")
	return d.Module == "access" && coreauthz.ValidPermissionName(d.Name, d.Module) &&
		(resource == "dashboard" || resource == "users" || resource == "roles" || resource == "permissions" || resource == "security_policy")
}

func ensureMemberCatalogue(db coredatabase.TenantDB, definitions []corecontracts.PermissionDefinition) error {
	for _, d := range definitions {
		if !accessTenantPermission(d) {
			return errors.New("permission is outside tenant catalogue")
		}
	}
	return db.Transaction(func(tx coredatabase.TenantDB) error {
		for _, d := range definitions {
			id, err := tenantID()
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			// Conflict on the natural key preserves the stable identity and
			// all grants; the builder has no upsert, so this is native SQL
			// stamped with the tenant in scope.
			if _, err := tx.Exec("INSERT INTO "+tx.Name("member_permissions")+" (tenant_id,id,name,module,description,created_at,updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT (tenant_id,name) DO UPDATE SET module=excluded.module,description=excluded.description,updated_at=excluded.updated_at",
				tx.TenantID, id, d.Name, d.Module, d.Description, now, now); err != nil {
				return err
			}
		}
		return nil
	})
}

type MemberAuthorization struct{ *memberDatabase }

// Permissions returns the names of every permission an active account holds
// directly or through a role, in one statement (PERF-F4). Every subquery
// carries tenant_id on both sides of its joins, so matching IDs of another
// tenant and dangling grants never count.
func (a *MemberAuthorization) Permissions(ctx context.Context, userID uint) ([]string, error) {
	a, scopeErr := a.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	if userID == 0 {
		return nil, nil
	}
	u, p := a.db.Name("member_users"), a.db.Name("member_permissions")
	pu, ru, r, pr := a.db.Name("member_permission_user"), a.db.Name("member_role_user"), a.db.Name("member_roles"), a.db.Name("member_permission_role")
	active := u + ".tenant_id = ? AND " + u + ".id = ? AND COALESCE(" + u + ".status, 'active') = 'active'"
	direct := "SELECT " + pu + ".permission_id FROM " + pu +
		" JOIN " + u + " ON " + u + ".tenant_id = " + pu + ".tenant_id AND " + u + ".id = " + pu + ".user_id" +
		" WHERE " + active
	viaRole := "SELECT " + pr + ".permission_id FROM " + pr +
		" JOIN " + r + " ON " + r + ".tenant_id = " + pr + ".tenant_id AND " + r + ".id = " + pr + ".role_id" +
		" JOIN " + ru + " ON " + ru + ".tenant_id = " + r + ".tenant_id AND " + ru + ".role_id = " + r + ".id" +
		" JOIN " + u + " ON " + u + ".tenant_id = " + ru + ".tenant_id AND " + u + ".id = " + ru + ".user_id" +
		" WHERE " + active
	var names []string
	err := a.db.Table("member_permissions").
		Where("("+p+".id IN ("+direct+") OR "+p+".id IN ("+viaRole+"))", a.db.TenantID, userID, a.db.TenantID, userID).
		Pluck("name", &names)
	return names, err
}

var _ corecontracts.PermissionChecker = (*MemberAuthorization)(nil)
var _ corecontracts.PermissionBatch = (*MemberAuthorization)(nil)

// allowsChunk bounds the IDs of one batch permission statement.
const allowsChunk = 500

// AllowsEach is Allows for several users (PERF-F15a): one statement per 500
// IDs selecting the active accounts with a direct or role grant. Every join
// and subquery carries tenant_id on both sides, as in Allows, so another
// tenant's rows with the same IDs and dangling grants never authorize.
func (a *MemberAuthorization) AllowsEach(ctx context.Context, users []uint, permission string) (map[uint]bool, error) {
	out := map[uint]bool{}
	a, scopeErr := a.at(ctx)
	if scopeErr != nil {
		return out, scopeErr
	}
	ids := make([]uint, 0, len(users))
	for _, id := range memberUnique(users) {
		if id != 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || permission == "" {
		return out, nil
	}
	u, p := a.db.Name("member_users"), a.db.Name("member_permissions")
	pu, ru, r, pr := a.db.Name("member_permission_user"), a.db.Name("member_role_user"), a.db.Name("member_roles"), a.db.Name("member_permission_role")
	direct := "EXISTS (SELECT 1 FROM " + pu +
		" JOIN " + p + " ON " + p + ".tenant_id = " + pu + ".tenant_id AND " + p + ".id = " + pu + ".permission_id" +
		" WHERE " + pu + ".tenant_id = " + u + ".tenant_id AND " + pu + ".user_id = " + u + ".id AND " + p + ".name = ?)"
	viaRole := "EXISTS (SELECT 1 FROM " + ru +
		" JOIN " + r + " ON " + r + ".tenant_id = " + ru + ".tenant_id AND " + r + ".id = " + ru + ".role_id" +
		" JOIN " + pr + " ON " + pr + ".tenant_id = " + r + ".tenant_id AND " + pr + ".role_id = " + r + ".id" +
		" JOIN " + p + " ON " + p + ".tenant_id = " + pr + ".tenant_id AND " + p + ".id = " + pr + ".permission_id" +
		" WHERE " + ru + ".tenant_id = " + u + ".tenant_id AND " + ru + ".user_id = " + u + ".id AND " + p + ".name = ?)"
	for start := 0; start < len(ids); start += allowsChunk {
		chunk := ids[start:min(start+allowsChunk, len(ids))]
		var found []uint
		if err := a.db.Table("member_users").WhereIn(u+".id", anyIDs(chunk)).
			Where("COALESCE("+u+".status, 'active') = 'active'").
			Where("("+direct+" OR "+viaRole+")", permission, permission).
			Pluck(u+".id", &found); err != nil {
			return map[uint]bool{}, err
		}
		for _, id := range found {
			out[id] = true
		}
	}
	return out, nil
}

// Allows reports a direct or role grant of an active account. Every join
// carries tenant_id, so matching IDs of another tenant and dangling grants
// never authorize.
func (a *MemberAuthorization) Allows(ctx context.Context, userID uint, permission string) (bool, error) {
	a, scopeErr := a.at(ctx)
	if scopeErr != nil {
		return false, scopeErr
	}
	if userID == 0 || permission == "" {
		return false, nil
	}
	u, p := a.db.Name("member_users"), a.db.Name("member_permissions")
	pu, ru, r, pr := a.db.Name("member_permission_user"), a.db.Name("member_role_user"), a.db.Name("member_roles"), a.db.Name("member_permission_role")
	active := u + ".id = ? AND " + p + ".name = ? AND COALESCE(" + u + ".status, 'active') = 'active'"
	direct, err := a.db.Table("member_users").
		Join("JOIN "+pu+" ON "+pu+".tenant_id = "+u+".tenant_id AND "+pu+".user_id = "+u+".id").
		Join("JOIN "+p+" ON "+p+".tenant_id = "+pu+".tenant_id AND "+p+".id = "+pu+".permission_id").
		Where(active, userID, permission).Exists()
	if err != nil || direct {
		return direct, err
	}
	return a.db.Table("member_users").
		Join("JOIN "+ru+" ON "+ru+".tenant_id = "+u+".tenant_id AND "+ru+".user_id = "+u+".id").
		Join("JOIN "+r+" ON "+r+".tenant_id = "+ru+".tenant_id AND "+r+".id = "+ru+".role_id").
		Join("JOIN "+pr+" ON "+pr+".tenant_id = "+r+".tenant_id AND "+pr+".role_id = "+r+".id").
		Join("JOIN "+p+" ON "+p+".tenant_id = "+pr+".tenant_id AND "+p+".id = "+pr+".permission_id").
		Where(active, userID, permission).Exists()
}
