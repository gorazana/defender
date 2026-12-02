package repositories

import (
	"context"
	"errors"
	c "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/entities"
	"time"
)

// HelpOwnerStatus is a read-only port for the authorized Tenancy coordinator.
// The platform actor remains platform-scoped while the operation's context is
// a trusted target tenant scope held under TenantOperations' read lock.
type HelpOwnerStatus struct{}

func (HelpOwnerStatus) HasOwner(ctx context.Context, a c.HelpActor) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if scope.From(ctx).Tenant == 0 || a.UserID() == 0 || a.TenantID() != 0 || a.Audience() != c.HelpPlatformOperator || !a.Allows("tenancy.tenants.update") || !a.Allows("tenancy.tenants.view") || !a.Enabled("access") {
		return false, errors.New("owner check not authorized")
	}
	t, err := facades.TenantDB(ctx)
	if err != nil {
		return false, err
	}
	n, err := t.Model(&entities.MemberUser{}).Where("status = ?", "active").Where("EXISTS (SELECT 1 FROM member_role_user ru JOIN member_roles r ON r.tenant_id = ru.tenant_id AND r.id = ru.role_id WHERE ru.tenant_id = member_users.tenant_id AND ru.user_id = member_users.id AND r.name = ?)", "owner").Count()
	return n > 0, err
}

// HelpInvitedWithRole checks an active colleague or a genuinely pending
// invitation, with a role in the same tenant. Native token cleanup cannot undo
// the achieved active-colleague state.
func HelpInvitedWithRole(ctx context.Context, actor uint) (bool, error) {
	t, err := facades.TenantDB(ctx)
	if err != nil {
		return false, err
	}
	n, err := t.Model(&entities.MemberUser{}).Where("id <> ?", actor).
		Where("EXISTS (SELECT 1 FROM member_role_user ru JOIN member_roles r ON r.tenant_id = ru.tenant_id AND r.id = ru.role_id WHERE ru.tenant_id = member_users.tenant_id AND ru.user_id = member_users.id)").
		Where("(status = ? OR (status = ? AND EXISTS (SELECT 1 FROM member_account_tokens tok WHERE tok.tenant_id = member_users.tenant_id AND tok.user_id = member_users.id AND tok.purpose = ? AND tok.used_at IS NULL AND tok.expires_at > ?)))", "active", "invited", "invite", time.Now().UnixMilli()).Count()
	return n > 0, err
}
