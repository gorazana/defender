package repositories

import (
	"strings"

	"github.com/goravel/framework/contracts/foundation"

	coreauthz "github.com/gorazana/core/authz"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/module"
)

// permissionOwner reads the namespace; every write boundary validates the full
// Name with ValidPermissionName before this namespace reaches persistence.
func permissionOwner(name string) string {
	owner, _, _ := strings.Cut(name, ".")
	return owner
}

func registeredTenancyPermissions(app foundation.Application) (map[string]bool, error) {
	registry, err := module.Of(app)
	if err != nil {
		return nil, err
	}
	if _, err := registry.Observe(); err != nil {
		return nil, err
	}
	trusted := make(map[string]bool)
	for _, permission := range coresecurity.Declarations.All(registry) {
		if permission.Available != coresecurity.InstallationOnly && permissionOwner(permission.Name) == "tenancy" {
			trusted[permission.Name] = true
		}
	}
	return trusted, nil
}

func registeredPermissionAllowed(d coresecurity.Permission, trustedTenancy map[string]bool) bool {
	owner := permissionOwner(d.Name)
	return coreauthz.ValidPermissionName(d.Name, owner) && len(d.Label) <= 255 &&
		(owner != "access" || accessTenantPermission(d)) &&
		(owner != "tenancy" || trustedTenancy[d.Name])
}

// accessTenantPermission reports an Access permission that a tenant store may hold.
func accessTenantPermission(d coresecurity.Permission) bool {
	owner, rest, _ := strings.Cut(d.Name, ".")
	resource, _, _ := strings.Cut(rest, ".")
	return owner == "access" && coreauthz.ValidPermissionName(d.Name, owner) &&
		(resource == "dashboard" || resource == "users" || resource == "roles" || resource == "permissions" || resource == "security_policy")
}
