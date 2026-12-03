// Package labels supplies contextual display text for known Access defaults.
package labels

import (
	"context"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
)

// PermissionDescription translates an unchanged code-defined description.
// Stored custom text, including whitespace and empty text, stays verbatim.
func PermissionDescription(ctx context.Context, name, owner, stored string) string {
	registry, err := module.Of(facades.App())
	if err != nil || stored == "" {
		return stored
	}
	if _, err := registry.Observe(); err != nil {
		return stored
	}
	for _, contribution := range registry.Contributions(coresecurity.Declarations.Name()) {
		registered, ok := contribution.Item.(coresecurity.Permission)
		if !ok || contribution.Owner != owner || registered.Name != name || registered.Label != stored {
			continue
		}
		if translated, ok := corehttp.Lookup(ctx, "access.permission."+name, nil); ok {
			return translated
		}
		return corehttp.Sentence(stored)
	}
	return stored
}

// RoleName translates only the known built-in owner title in a tenant scope.
// It does not supply a fallback for an empty stored title.
func RoleName(ctx context.Context, name, stored string) string {
	return ownerLabel(ctx, name, stored, "Tenant owner", "access.role.owner.name")
}

// RoleDescription translates only the known built-in owner description.
func RoleDescription(ctx context.Context, name, stored string) string {
	return ownerLabel(ctx, name, stored, "Explicit administration permissions for this tenant", "access.role.owner.description")
}

func ownerLabel(ctx context.Context, name, stored, original, key string) string {
	if scope.From(ctx).Tenant == 0 || name != "owner" || stored != original {
		return stored
	}
	if translated, ok := corehttp.Lookup(ctx, key, nil); ok {
		return translated
	}
	return stored
}
