package labels

import (
	"context"
	"fmt"
	"testing"

	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	"github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
)

func TestPermissionDescriptionsRequireFinalizedHealthyOwningRegistry(t *testing.T) {
	first, registry, firstText := labelReadinessApp(t, "First default", "First translated")
	second, other, secondText := labelReadinessApp(t, "Second default", "Second translated")
	if err := other.Finalize(); err != nil {
		t.Fatal(err)
	}
	previous := frameworkfoundation.App
	t.Cleanup(func() { frameworkfoundation.App = previous })
	read := func(app foundation.Application, stored string) string {
		frameworkfoundation.App = app
		return PermissionDescription(t.Context(), "access.users.view", "access", stored)
	}
	assertOther := func(t *testing.T) {
		t.Helper()
		if got := read(second, "Second default"); got != "Second translated" {
			t.Fatalf("other application's translation changed: %q", got)
		}
		calls := secondText.calls
		if got := read(second, "First default"); got != "First default" || secondText.calls != calls {
			t.Fatalf("another application's declaration was adopted: %q, calls=%d", got, secondText.calls)
		}
	}
	t.Run("prepared", func(t *testing.T) {
		if err := registry.Err(); err != nil {
			t.Fatalf("fixture must have a healthy prepared registry: %v", err)
		}
		if got := read(first, "First default"); got != "First default" || firstText.calls != 0 {
			t.Fatalf("partial declarations translated stored text: %q, calls=%d", got, firstText.calls)
		}
		assertOther(t)
	})
	t.Run("finalized", func(t *testing.T) {
		if err := registry.Finalize(); err != nil {
			t.Fatal(err)
		}
		if got := read(first, "First default"); got != "First translated" || firstText.calls != 1 {
			t.Fatalf("healthy declaration did not translate: %q, calls=%d", got, firstText.calls)
		}
		assertOther(t)
	})
	t.Run("rejected late contribution", func(t *testing.T) {
		security.Declarations.Add(module.For(first, "access"), security.Permission{Name: "access.roles.view"})
		calls := firstText.calls
		for _, stored := range []string{"First default", "", "  custom text  "} {
			if got := read(first, stored); got != stored || firstText.calls != calls {
				t.Fatalf("unhealthy declarations changed stored text %q: %q, calls=%d", stored, got, firstText.calls)
			}
		}
		assertOther(t)
	})
}

type readinessTranslator struct {
	text  string
	calls int
}

func (t *readinessTranslator) Lookup(context.Context, string, map[string]any) (string, bool) {
	t.calls++
	return t.text, true
}
func (t *readinessTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	value, _ := t.Lookup(ctx, key, params)
	return value
}
func (*readinessTranslator) Messages(context.Context, ...string) map[string]string { return nil }

func labelReadinessApp(t *testing.T, label, translated string) (foundation.Application, *module.Registry, *readinessTranslator) {
	t.Helper()
	app := fakes.App(t)
	cfg := app.MakeConfig()
	cfg.Add("core.capabilities", map[string]string{})
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Readiness fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"access","package":"example.test/access","version":"1.0.0","core":%q,"title":"Access","summary":"Readiness fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	security.Declarations.Add(module.For(app, "access"), security.Permission{Name: "access.users.view", Label: label})
	translator := &readinessTranslator{text: translated}
	app.Instance(contracts.TranslatorBinding, translator)
	return app, registry, translator
}
