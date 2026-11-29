package domain

import (
	"sort"
	coredomain "github.com/gorazana/core/domain"
)

type Permission struct {
	coredomain.Base
	Name        string `json:"name"`
	Module      string `json:"module"`
	Description string `json:"description"`
}

type Role struct {
	coredomain.Base
	Name        string       `json:"name"`
	DisplayName string       `json:"display_name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions,omitempty"`
}

func (u *User) EffectivePermissions() []Permission {
	if u == nil {
		return nil
	}
	byName := make(map[string]Permission)
	for _, role := range u.Roles {
		for _, permission := range role.Permissions {
			byName[permission.Name] = permission
		}
	}
	for _, permission := range u.Permissions {
		byName[permission.Name] = permission
	}
	permissions := make([]Permission, 0, len(byName))
	for _, permission := range byName {
		permissions = append(permissions, permission)
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i].Name < permissions[j].Name })
	return permissions
}
