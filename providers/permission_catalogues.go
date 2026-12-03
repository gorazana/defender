package providers

import "github.com/gorazana/core/contracts/security"

func permissionCatalogues(declarations []security.Permission) (tenant, installation []security.Permission) {
	for _, permission := range declarations {
		if permission.Available != security.InstallationOnly {
			tenant = append(tenant, permission)
		}
		if permission.Available != security.TenantOnly {
			installation = append(installation, permission)
		}
	}
	return tenant, installation
}
