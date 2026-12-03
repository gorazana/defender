package defender

import coresecurity "github.com/gorazana/core/contracts/security"

// Permissions declares the access module catalogue.
func Permissions() []coresecurity.Permission {
	definitions := []coresecurity.Permission{
		{
			Name:  "access.dashboard.view",
			Label: "Open the backend overview",
		},
	}
	for _, resource := range []string{"users", "roles", "permissions"} {
		for _, action := range []string{"view", "create", "update", "delete"} {
			definitions = append(
				definitions,
				coresecurity.Permission{
					Name:  "access." + resource + "." + action,
					Label: action + " " + resource,
				},
			)
		}
	}
	// Account security (M-ACCOUNTS).
	return append(definitions,
		coresecurity.Permission{Name: "access.users.invite", Label: "Invite people by email"},
		coresecurity.Permission{Name: "access.users.reset_mfa", Label: "Reset another person's two-step verification"},
		coresecurity.Permission{Name: "access.security_policy.manage", Label: "Change the sign-in security policy"},
	)
}
