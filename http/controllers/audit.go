package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/audit"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/domain"
)

// AuditTypes are the events Access records; the provider declares them.
var AuditTypes = []audit.Type{
	{Name: "access.session.signed_in", Version: 1},
	{Name: "access.session.sign_in_failed", Version: 1},
	{Name: "access.session.signed_out", Version: 1},
	{Name: "access.account.registered", Version: 1},
	{Name: "access.account.password_changed", Version: 1},
	{Name: "access.account.avatar_changed", Version: 1},
	{Name: "access.account.avatar_removed", Version: 1},
	{Name: "access.account.password_reset_requested", Version: 1},
	{Name: "access.account.password_reset", Version: 1},
	{Name: "access.account.email_verified", Version: 1},
	{Name: "access.user.created", Version: 1},
	{Name: "access.user.invited", Version: 1},
	{Name: "access.account.invitation_accepted", Version: 1},
	{Name: "access.account.session_revoked", Version: 1},
	{Name: "access.account.two_factor_enabled", Version: 1},
	{Name: "access.account.two_factor_disabled", Version: 1},
	{Name: "access.account.recovery_codes_replaced", Version: 1},
	{Name: "access.user.two_factor_reset", Version: 1},
	{Name: "access.user.updated", Version: 1},
	{Name: "access.user.password_replaced", Version: 1},
	{Name: "access.user.status_changed", Version: 1},
	{Name: "access.user.deleted", Version: 1},
	{Name: "access.user.bulk_changed", Version: 1},
	// The account was linked to a person record (users page).
	{Name: "access.user.person_linked", Version: 1},
	{Name: "access.role.created", Version: 1},
	{Name: "access.role.updated", Version: 1},
	{Name: "access.role.deleted", Version: 1},
	{Name: "access.role.bulk_deleted", Version: 1},
	{Name: "access.request.rate_limited", Version: 1},
	// One-time account links (ADR-23 R62.5): never the token or URL.
	{Name: "access.link.issued", Version: 1},
	{Name: "access.link.revoked", Version: 1},
	{Name: "access.link.redeemed", Version: 1},
}

// record writes one Access event; action is "<subject>.<verb>".
func record(ctx context.Context, action, outcome, kind string, id uint, label string, changes []corecontracts.AuditChange, metadata map[string]string) {
	subjectID := ""
	if id != 0 {
		subjectID = fmt.Sprint(id)
	}
	owner, typ := "access", "access."+action
	if strings.HasPrefix(action, "sso.") {
		owner, typ = "sso", action
		action = strings.TrimPrefix(action, "sso.")
	}
	corehttp.Audit(ctx, corecontracts.AuditEvent{Type: typ, Module: owner, Action: action, Outcome: outcome,
		SubjectKind: kind, SubjectID: subjectID, SubjectLabel: label, Changes: changes, Metadata: metadata})
}

func change(changes []corecontracts.AuditChange, field string, before, after any) []corecontracts.AuditChange {
	if fmt.Sprint(before) == fmt.Sprint(after) {
		return changes
	}
	return append(changes, corecontracts.AuditChange{Field: field, Before: before, After: after})
}

func roleNames(roles []domain.Role) string {
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func permissionNames(permissions []domain.Permission) string {
	names := make([]string, 0, len(permissions))
	for _, p := range permissions {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// userChanges lists what an update changed, including grants.
func userChanges(before, after *domain.User) []corecontracts.AuditChange {
	if before == nil {
		before = &domain.User{}
	}
	var c []corecontracts.AuditChange
	c = change(c, "name", before.Name, after.Name)
	c = change(c, "email", before.Email, after.Email)
	c = change(c, "status", before.Status, after.Status)
	c = change(c, "roles", roleNames(before.Roles), roleNames(after.Roles))
	c = change(c, "permissions", permissionNames(before.Permissions), permissionNames(after.Permissions))
	return c
}

// roleChanges lists what a role update changed, including its grants.
func roleChanges(before, after *domain.Role) []corecontracts.AuditChange {
	if before == nil {
		before = &domain.Role{}
	}
	var c []corecontracts.AuditChange
	c = change(c, "name", before.Name, after.Name)
	c = change(c, "display_name", before.DisplayName, after.DisplayName)
	c = change(c, "description", before.Description, after.Description)
	c = change(c, "permissions", permissionNames(before.Permissions), permissionNames(after.Permissions))
	return c
}

func outcomeOf(err error) string {
	if err == nil {
		return corecontracts.AuditSuccess
	}
	return corecontracts.AuditFailed
}

func joinIDs(ids []uint) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprint(id))
	}
	return strings.Join(parts, ",")
}
