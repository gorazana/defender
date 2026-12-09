// Package realm answers whether the application serves an installation
// realm (ADR-23 R63.1). It is the one place Defender compares a provider
// key; internal, so only Defender's own packages (the first-account command,
// the link address and the browser seed) use it.
package realm

import (
	"github.com/goravel/framework/contracts/foundation"

	coretenancy "github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
)

// installationServed reports whether app serves an installation realm: the
// provider bound for tenancy.tenants is a module other than core. Without
// one (core's default), every host enters the one tenant and no account
// lives in tenant 0. Before providers are selected it is errs.Unavailable
// access.realm.unknown.
func installationServed(app foundation.Application) (bool, error) {
	registry, err := module.Of(app)
	if err != nil {
		return false, err
	}
	owner, ok := registry.ProviderOf(coretenancy.TenantsBinding)
	if !ok {
		return false, errs.New(errs.Unavailable, "access.realm.unknown", "access.access_unavailable")
	}
	return owner != "core", nil
}

// InstallationServed is installationServed for Defender's packages.
func InstallationServed(app foundation.Application) (bool, error) { return installationServed(app) }
