package controllers

import (
	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/access"
)

// registeredRolePresets reads runtime suggestions only after the owning
// application's registry has finalized successfully. Boot validates the same
// declarations through access.Presets before that boundary.
func registeredRolePresets(app foundation.Application) ([]access.RolePreset, error) {
	registry, err := module.Of(app)
	if err != nil {
		return nil, err
	}
	if _, err := registry.Observe(); err != nil {
		return nil, err
	}
	return access.Presets(registry)
}
