package repositories

import (
	"strings"

	coreauthz "github.com/gorazana/core/authz"
	coresecurity "github.com/gorazana/core/contracts/security"
)

// permissionOwner reads the namespace; every write boundary validates the full
// Name with ValidPermissionName before this namespace reaches persistence.
func permissionOwner(name string) string {
	owner, _, _ := strings.Cut(name, ".")
	return owner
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
