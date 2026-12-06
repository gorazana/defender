package fixture

import (
	"strings"
	"testing"

	"app/bootstrap"
	"github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/contracts/route"
	"github.com/goravel/framework/database/driver"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/module"
)

// Boot releases the framework's cached SQL connections before the test
// removes the directory containing its database.
func Boot(t *testing.T, routes ...func(route.Router)) foundation.Application {
	t.Helper()
	t.Cleanup(driver.CloseConnections)
	builder := bootstrap.Setup()
	if len(routes) != 0 {
		// Fixture endpoints belong to Access and must be captured before the
		// generated bootstrap finalizes its registry. Keep every real route,
		// provider, middleware and finalization callback in that bootstrap.
		builder.WithRouting(func() {
			app := facades.App()
			registry, err := module.Of(app)
			if err != nil {
				t.Fatal(err)
			}
			pipeline.Routes.Add(module.For(app, "access"), routes...)
			if err := registry.Err(); err != nil {
				t.Fatal(err)
			}
			for _, register := range pipeline.Routes.All(registry) {
				register(app.MakeRoute())
			}
		})
	}
	return builder.Create()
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
