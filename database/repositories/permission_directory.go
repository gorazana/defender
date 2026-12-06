package repositories

import (
	"context"
	coresecurity "github.com/gorazana/core/contracts/security"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/entities"
)

// PermissionDirectory implements core PermissionDirectory for the tenant in
// ctx's scope: installed permissions and the active accounts holding one.
type PermissionDirectory struct{}

var _ corecontracts.PermissionDirectory = PermissionDirectory{}

func (PermissionDirectory) Installed(ctx context.Context) ([]coresecurity.Permission, error) {
	_, _, _, checker, err := NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	var rows []entities.MemberPermission
	if err := checker.db.Model(&entities.MemberPermission{}).Order("name").Find(&rows); err != nil {
		return nil, err
	}
	out := make([]coresecurity.Permission, 0, len(rows))
	for _, row := range rows {
		out = append(out, coresecurity.Permission{Name: row.Name, Label: row.Description})
	}
	return out, nil
}

func (PermissionDirectory) Holders(ctx context.Context, permission string) ([]uint, error) {
	_, _, _, checker, err := NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	return checker.Holders(permission)
}

// Holders lists the active accounts with a direct or role grant; joins
// carry tenant_id like Allows.
func (a *MemberAuthorization) Holders(permission string) ([]uint, error) {
	if permission == "" {
		return nil, nil
	}
	u, p := a.db.Name("member_users"), a.db.Name("member_permissions")
	pu, ru, r, pr := a.db.Name("member_permission_user"), a.db.Name("member_role_user"), a.db.Name("member_roles"), a.db.Name("member_permission_role")
	active := p + ".name = ? AND COALESCE(" + u + ".status, 'active') = 'active'"
	var direct, byRole []uint
	if err := a.db.Table("member_users").
		Join("JOIN "+pu+" ON "+pu+".tenant_id = "+u+".tenant_id AND "+pu+".user_id = "+u+".id").
		Join("JOIN "+p+" ON "+p+".tenant_id = "+pu+".tenant_id AND "+p+".id = "+pu+".permission_id").
		Where(active, permission).Pluck(u+".id", &direct); err != nil {
		return nil, err
	}
	if err := a.db.Table("member_users").
		Join("JOIN "+ru+" ON "+ru+".tenant_id = "+u+".tenant_id AND "+ru+".user_id = "+u+".id").
		Join("JOIN "+r+" ON "+r+".tenant_id = "+ru+".tenant_id AND "+r+".id = "+ru+".role_id").
		Join("JOIN "+pr+" ON "+pr+".tenant_id = "+r+".tenant_id AND "+pr+".role_id = "+r+".id").
		Join("JOIN "+p+" ON "+p+".tenant_id = "+pr+".tenant_id AND "+p+".id = "+pr+".permission_id").
		Where(active, permission).Pluck(u+".id", &byRole); err != nil {
		return nil, err
	}
	return memberUnique(append(direct, byRole...)), nil
}
