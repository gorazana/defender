package mappers

import (
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

func PermissionsToDomain(records []entities.Permission) []domain.Permission {
	if records == nil {
		return nil
	}
	result := make([]domain.Permission, 0, len(records))
	for _, p := range records {
		result = append(result, domain.Permission{Base: coredomain.Base{ID: p.ID, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}, Name: p.Name, Module: p.Module, Description: p.Description})
	}
	return result
}

func RolesToDomain(records []entities.Role) []domain.Role {
	if records == nil {
		return nil
	}
	result := make([]domain.Role, 0, len(records))
	for _, r := range records {
		result = append(result, domain.Role{Base: coredomain.Base{ID: r.ID, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}, Name: r.Name, DisplayName: r.DisplayName, Description: r.Description, Permissions: PermissionsToDomain(r.Permissions)})
	}
	return result
}
