package providers

import "github.com/gorazana/core/contracts/security"

func tenantCatalogue(declarations []security.Permission) (tenant []security.Permission) {
	for _, permission := range declarations {
		if permission.Available != security.InstallationOnly {
			tenant = append(tenant, permission)
		}
	}
	return tenant
}
