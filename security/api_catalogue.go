package security

import (
	"context"
	"errors"
	"github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/labels"
	"strings"
)

type APIGrantCatalogue struct {
	Directory func(context.Context) (contracts.UserDirectory, error)
}

var _ corecontracts.APIPermissionCatalogue = (*APIGrantCatalogue)(nil)

func NewAPIGrantCatalogue() *APIGrantCatalogue {
	return &APIGrantCatalogue{Directory: func(ctx context.Context) (contracts.UserDirectory, error) {
		if scope.From(ctx).Tenant != 0 {
			users, _, _, _, err := repositories.NewMemberRepositories(ctx)
			return users, err
		}
		return repositories.NewUsers(), nil
	}}
}
func (c APIGrantCatalogue) Available(ctx context.Context, id uint) ([]coresecurity.Permission, error) {
	if corecontracts.IdentityKindOf(id) != corecontracts.IdentityHuman {
		return nil, nil
	}
	directory, err := c.Directory(ctx)
	if err != nil {
		return nil, err
	}
	user, err := directory.Get(ctx, id)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if user == nil || user.ID != id || !user.Active() {
		return nil, nil
	}
	tenant := scope.From(ctx).Tenant != 0
	result := []coresecurity.Permission{}
	for _, permission := range user.EffectivePermissions() {
		if !authz.ValidPermissionName(permission.Name, permission.Module) || permission.Module == "support" {
			continue
		}
		parts := strings.Split(permission.Name, ".")
		if tenant && strings.HasPrefix(parts[1], "platform_") {
			continue
		}
		result = append(result, coresecurity.Permission{Name: permission.Name, Label: labels.PermissionDescription(ctx, permission.Name, permission.Module, permission.Description)})
	}
	return result, nil
}
