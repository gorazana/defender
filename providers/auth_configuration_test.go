package providers

import (
	"path/filepath"
	"reflect"
	"testing"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/testing/fakes"
)

// Isolate the production Configure method from unrelated registration and boot.
type authConfigurationFixture struct{ *AccessProvider }

func (*authConfigurationFixture) Relationship() binding.Relationship { return binding.Relationship{} }
func (*authConfigurationFixture) Register(foundation.Application)    {}
func (*authConfigurationFixture) Boot(foundation.Application)        {}

func TestAccessConfigureClaimsNamedAuthenticationEntries(t *testing.T) {
	for _, tc := range []struct{ name, preset, want string }{
		{"empty", "", "user"},
		{"application guard", "external", "external"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_KEY", "0123456789abcdef0123456789abcdef")
			t.Setenv("AUTH_REGISTRATION_ENABLED", "true")
			cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
			if tc.preset != "" {
				cfg.Add("auth.defaults.guard", tc.preset)
			}
			app := fakes.App(t)
			app.Instance(binding.Config, cfg)
			provider := &authConfigurationFixture{&AccessProvider{}}
			r := module.NewRegistry(
				accessIntegrationModule(t, "core", nil, nil),
				accessIntegrationModule(t, "access", nil, nil, provider),
			)
			module.Bind(app, r)
			if got := r.Providers(cfg); len(got) != 1 || got[0] != provider {
				t.Fatalf("Configure refused: %v", r.Err())
			}
			if err := r.Finalize(); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"defaults": map[string]any{"guard": tc.want},
				"guards": map[string]any{
					"tenant": map[string]any{"driver": "tenant-session", "provider": "tenant"},
					"user":   map[string]any{"driver": "session", "provider": "user"},
				},
				"providers": map[string]any{
					"tenant": map[string]any{"driver": "tenant"},
					"user":   map[string]any{"driver": "orm"},
				},
			}
			if got := cfg.Get("auth"); !reflect.DeepEqual(got, want) {
				t.Fatalf("auth = %#v; want %#v", got, want)
			}
			if !cfg.GetBool("access.registration_enabled") {
				t.Fatal("registration setting was lost")
			}
		})
	}
}
