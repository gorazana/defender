package repositories

import (
	"context"

	"github.com/gorazana/core/authz/permissionset"
)

// grantsChanged drops the permission sets of ctx's request or job attempt
// (PERF-F4, PA-05), so a check after this write reloads.
//
// Rule: every repository method that writes account existence, status or
// password, role membership, role or user grants, or the permission catalogue
// defers grantsChanged(ctx) as its first statement (it then runs after the
// transaction has committed or failed). Callers today: MemberRoles and Roles
// Create/Update/Delete; Users.Create; MemberUsers and Users CreateWithAccess,
// UpdateWithAccess, UpdatePassword, Delete, SetStatus, AddRole (and
// MemberUsers.Create); ProvisionTenantOwner, ResetTenantOwnerPassword;
// InstallMemberPermissions, InstallRegisteredPermissions,
// ImportMemberAccounts, PruneMemberPermissions; ExternalIdentities.Resolve
// and Erase;
// PersonalData.Erase.
//
// It also drops the request's identity snapshots (permissionset Cache.Actor,
// PERF-F5), so every writer of an account's name, email, status, existence or
// roles must keep deferring it.
func grantsChanged(ctx context.Context) { permissionset.Forget(ctx) }
