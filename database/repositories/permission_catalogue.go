package repositories

import (
	"strings"
)

// permissionOwner reads the namespace; every write boundary validates the full
// Name with ValidPermissionName before this namespace reaches persistence.
func permissionOwner(name string) string {
	owner, _, _ := strings.Cut(name, ".")
	return owner
}
