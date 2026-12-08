package defender

import coresecurity "github.com/gorazana/core/contracts/security"

// Permissions declares the access module catalogue.
func Permissions() []coresecurity.Permission {
	definitions := []coresecurity.Permission{
		{
			Name:      "access.dashboard.view",
			Label:     "Open the backend overview",
			Available: coresecurity.Everywhere,
		},
	}
	for _, resource := range []string{"users", "roles", "permissions"} {
		for _, action := range []string{"view", "create", "update", "delete"} {
			definitions = append(
				definitions,
				coresecurity.Permission{
					Name:      "access." + resource + "." + action,
					Label:     action + " " + resource,
					Available: coresecurity.Everywhere,
				},
			)
		}
	}
	// Account security (M-ACCOUNTS).
	return append(definitions,
		coresecurity.Permission{Name: "access.users.invite", Label: "See, renew and withdraw invitation links", Available: coresecurity.Everywhere},
		coresecurity.Permission{Name: "access.users.reset_password", Label: "Send another person a password reset link", Available: coresecurity.Everywhere},
		coresecurity.Permission{Name: "access.users.reset_mfa", Label: "Reset another person's two-step verification", Available: coresecurity.Everywhere},
		coresecurity.Permission{Name: "access.security_policy.manage", Label: "Change the sign-in security policy", Available: coresecurity.Everywhere},
	)
}
