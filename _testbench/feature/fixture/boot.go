package fixture

import (
	"strings"
	"testing"

	"app/bootstrap"
	"github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/database/driver"
	"github.com/gorazana/core/module"
)

// Boot releases the framework's cached SQL connections before the test
// removes the directory containing its database.
func Boot(t *testing.T) foundation.Application {
	t.Helper()
	t.Cleanup(driver.CloseConnections)
	return bootstrap.Boot()
}

// InstallModulesCommand applies all modules as newly installed in this
// disposable fixture. Call after migrate, before any role or user seeding.
func InstallModulesCommand(t *testing.T, app foundation.Application) string {
	t.Helper()
	registry, err := module.Of(app)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, descriptor := range registry.Modules() {
		keys = append(keys, descriptor.Manifest().Key)
	}
	return "modules:apply --installed=" + strings.Join(keys, ",")
}
