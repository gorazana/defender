package providers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/config"
	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/documents"
)

type accessIntegrationCase struct {
	name       string
	capability string
	provider   foundation.ServiceProvider
	required   []string
}

func accessIntegrations() []accessIntegrationCase {
	return []accessIntegrationCase{
		{"privacy", corecontracts.PrivacyRegistryBinding, &AccessPrivacyProvider{}, nil},
		{"data", corecontracts.DataRegistryBinding, &AccessDataProvider{}, []string{corecontracts.PermissionCheckerBinding, contracts.PasswordHasherBinding}},
		{"read sources", corecontracts.ReadSourceRegistryBinding, &AccessReadSourcesProvider{}, []string{corecontracts.PermissionCheckerBinding}},
	}
}

func TestAccessIntegrationsDeclareTheirOptionalCapabilities(t *testing.T) {
	data, err := os.ReadFile("../module.json")
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := manifest.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range accessIntegrations() {
		t.Run(tc.name, func(t *testing.T) {
			integration, ok := tc.provider.(module.Integration)
			if !ok || !slices.Equal(integration.Integrates(), []string{tc.capability}) {
				t.Fatal("provider does not declare its exact optional integration")
			}
			relation := tc.provider.(foundation.ServiceProviderWithRelations).Relationship()
			for _, capability := range append([]string{tc.capability}, tc.required...) {
				if !slices.Contains(relation.Dependencies, capability) {
					t.Errorf("missing ordering dependency %s", capability)
				}
				found := false
				for _, requirement := range metadata.Requires {
					if requirement.Capability == capability {
						found = true
						if requirement.Range != "^1" || requirement.Optional != (capability == tc.capability) {
							t.Errorf("integration requirement changed: %+v", requirement)
						}
					}
				}
				if !found {
					t.Errorf("missing manifest requirement %s", capability)
				}
			}
		})
	}
}

func TestAccessIntegrationSelectionPreservesRegistrations(t *testing.T) {
	for _, tc := range accessIntegrations() {
		t.Run(tc.name, func(t *testing.T) {
			for _, present := range []bool{false, true} {
				t.Run(fmt.Sprintf("registry_present=%t", present), func(t *testing.T) {
					app := fakes.App(t)
					cfg := &integrationSelectionConfig{values: map[string]any{"core.capabilities": map[string]any{}}}
					app.Instance(binding.Config, cfg)
					privacy, data, reads := &accessPrivacyRegistry{}, &accessDataRegistry{}, &accessReadRegistry{}
					ports := &accessIntegrationPorts{values: map[string]any{}}
					for _, name := range tc.required {
						switch name {
						case corecontracts.PermissionCheckerBinding:
							ports.values[name] = &struct {
								corecontracts.PermissionChecker
							}{}
						case contracts.PasswordHasherBinding:
							ports.values[name] = &struct{ contracts.PasswordHasher }{}
						default:
							t.Fatalf("unsupported integration fixture capability %s", name)
						}
					}
					if present {
						switch tc.capability {
						case corecontracts.PrivacyRegistryBinding:
							ports.values[tc.capability] = privacy
						case corecontracts.DataRegistryBinding:
							ports.values[tc.capability] = data
						case corecontracts.ReadSourceRegistryBinding:
							ports.values[tc.capability] = reads
						}
					}
					required := []manifest.Requirement{{Capability: tc.capability, Range: "^1", Optional: true}}
					for _, name := range tc.required {
						required = append(required, manifest.Requirement{Capability: name, Range: "^1"})
					}
					var provided []manifest.Capability
					for _, name := range ports.Relationship().Bindings {
						provided = append(provided, manifest.Capability{Capability: name, Version: manifest.APIVersion{Major: 1}})
					}
					registry := module.NewRegistry(
						accessIntegrationModule(t, "access", nil, required, tc.provider),
						accessIntegrationModule(t, "ports", provided, nil, ports),
					)
					module.Bind(app, registry)
					selected := registry.Providers(cfg)
					if err := registry.Err(); err != nil {
						t.Fatal(err)
					}
					if slices.Contains(selected, tc.provider) != present {
						t.Fatal("optional integration selection changed")
					}
					if _, installed := registry.Module("access"); !installed {
						t.Fatal("omission removed the installed module")
					}
					for _, provider := range selected {
						provider.Register(app)
					}
					for _, provider := range selected {
						provider.Boot(app)
					}
					if err := registry.Finalize(); err != nil {
						t.Fatal(err)
					}
					if !present {
						if len(privacy.items)+len(data.imports)+len(data.exports)+len(reads.items) != 0 {
							t.Fatal("omitted integration registered an item")
						}
						return
					}
					switch tc.capability {
					case corecontracts.PrivacyRegistryBinding:
						if len(privacy.items) != 1 {
							t.Fatalf("personal data registrations = %d", len(privacy.items))
						}
						item := privacy.items[0]
						if item.Key != "access.account" || item.Order != 100 || !slices.Equal(item.Kinds, []string{corecontracts.PrivacySubjectAccount}) || item.Labels["en"] != "Account" || item.Labels["fr"] != "Compte" || item.Export == nil || item.Erase == nil || item.Holds == nil {
							t.Fatal("personal data registration changed")
						}
					case corecontracts.DataRegistryBinding:
						if len(data.imports) != 1 || len(data.exports) != 1 {
							t.Fatalf("data registrations = %d, %d", len(data.imports), len(data.exports))
						}
						if data.imports[0].Schema().ID != documents.TargetID || data.exports[0].Schema().ID != documents.ExportID {
							t.Fatal("account import/export identity changed")
						}
					case corecontracts.ReadSourceRegistryBinding:
						if len(reads.items) != 1 {
							t.Fatalf("read source registrations = %d", len(reads.items))
						}
						accounts, ok := reads.items[0].(*documents.Accounts)
						if !ok || accounts.Schema().SourceID != documents.SourceID {
							t.Fatal("account read source changed")
						}
						checker, err := accounts.Checker()
						if err != nil || checker != ports.values[corecontracts.PermissionCheckerBinding] {
							t.Fatal("source permission checker is not owned by this app")
						}
					}
				})
			}
		})
	}
}

func TestIntegrationAccountCallbacksStayWithTheirApplication(t *testing.T) {
	first, second := fakes.App(t), fakes.App(t)
	for _, app := range []foundation.Application{first, second} {
		checker := &struct {
			corecontracts.PermissionChecker
		}{}
		passwords := &struct{ contracts.PasswordHasher }{}
		app.Instance(corecontracts.PermissionCheckerBinding, checker)
		app.Instance(contracts.PasswordHasherBinding, passwords)
		accounts := integrationAccounts(app)
		if got, err := accounts.Checker(); err != nil || got != checker {
			t.Fatal("permission callback crossed applications")
		}
		if got, err := accounts.Passwords(); err != nil || got != passwords {
			t.Fatal("password callback crossed applications")
		}
	}
}

type integrationSelectionConfig struct {
	config.Config
	values map[string]any
}

func (c *integrationSelectionConfig) Get(key string, defaults ...any) any {
	if value, ok := c.values[key]; ok {
		return value
	}
	if len(defaults) != 0 {
		return defaults[0]
	}
	return nil
}

type accessIntegrationPorts struct{ values map[string]any }

func (p *accessIntegrationPorts) Relationship() binding.Relationship {
	keys := make([]string, 0, len(p.values))
	for key := range p.values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return binding.Relationship{Bindings: keys}
}
func (p *accessIntegrationPorts) Register(app foundation.Application) {
	for key, value := range p.values {
		app.Instance(key, value)
	}
}
func (*accessIntegrationPorts) Boot(foundation.Application) {}

func accessIntegrationModule(t *testing.T, key string, provided []manifest.Capability, required []manifest.Requirement, providers ...foundation.ServiceProvider) module.Module {
	t.Helper()
	data, err := json.Marshal(manifest.Manifest{Schema: 2, Key: key, Package: "example.test/" + key, Version: "1.0.0", Core: "^0.8.0", Title: key, Summary: "Access integration fixture", Provides: provided, Requires: required})
	if err != nil {
		t.Fatal(err)
	}
	return module.New(data, providers...)
}

type accessPrivacyRegistry struct {
	corecontracts.PrivacyRegistry
	items []corecontracts.PersonalDataProvider
}

func (r *accessPrivacyRegistry) RegisterPersonalData(item corecontracts.PersonalDataProvider) error {
	r.items = append(r.items, item)
	return nil
}

type accessDataRegistry struct {
	corecontracts.DataRegistry
	imports []corecontracts.ImportTarget
	exports []corecontracts.ExportSource
}

func (r *accessDataRegistry) RegisterImportTarget(item corecontracts.ImportTarget) error {
	r.imports = append(r.imports, item)
	return nil
}
func (r *accessDataRegistry) RegisterExportSource(item corecontracts.ExportSource) error {
	r.exports = append(r.exports, item)
	return nil
}

type accessReadRegistry struct {
	corecontracts.ReadSourceRegistry
	items []corecontracts.ReadSource
}

func (r *accessReadRegistry) RegisterSource(item corecontracts.ReadSource) error {
	r.items = append(r.items, item)
	return nil
}
