package defender

import corecontracts "github.com/gorazana/core/contracts"

// Permissions declares the access module catalogue.
func Permissions() []corecontracts.PermissionDefinition {
	definitions := []corecontracts.PermissionDefinition{
		{
			Name:        "access.dashboard.view",
			Module:      "access",
			Description: "Open the backend overview",
		},
	}
	for _, resource := range []string{"users", "roles", "permissions"} {
		for _, action := range []string{"view", "create", "update", "delete"} {
			definitions = append(
				definitions,
				corecontracts.PermissionDefinition{
					Name:        "access." + resource + "." + action,
					Module:      "access",
					Description: action + " " + resource,
				},
			)
		}
	}
	// Account security (M-ACCOUNTS).
	return append(definitions,
		corecontracts.PermissionDefinition{Name: "access.users.invite", Module: "access", Description: "Invite people by email"},
		corecontracts.PermissionDefinition{Name: "access.users.reset_mfa", Module: "access", Description: "Reset another person's two-step verification"},
		corecontracts.PermissionDefinition{Name: "access.security_policy.manage", Module: "access", Description: "Change the sign-in security policy"},
	)
}
