package providers

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/testing/fakes"
)

type integrationRegistry interface{ Name() string }

type integrationRegistryFixture struct{ name string }

func (r *integrationRegistryFixture) Name() string { return r.name }

type nilIntegrationApplication struct{ foundation.Application }

func TestSelectedIntegrationUsesOnlyItsOwningApplication(t *testing.T) {
	global := frameworkfoundation.App
	first, second := fakes.App(t), fakes.App(t)
	first.Instance("example.registry", &integrationRegistryFixture{name: "first"})
	second.Instance("example.registry", &integrationRegistryFixture{name: "second"})
	for _, tc := range []struct {
		app  foundation.Application
		name string
	}{{first, "first"}, {second, "second"}} {
		calls := 0
		mustRegisterIntegration[integrationRegistry](tc.app, "example.registry", func(registry integrationRegistry) error {
			calls++
			if registry.Name() != tc.name {
				t.Fatalf("integration resolved %q; want %q", registry.Name(), tc.name)
			}
			return nil
		})
		if calls != 1 {
			t.Fatalf("registration called %d times", calls)
		}
	}
	if frameworkfoundation.App != global {
		t.Fatal("integration changed the process application")
	}
}

func TestSelectedIntegrationRefusesBrokenBindingsBeforeRegistration(t *testing.T) {
	for _, name := range []string{"nil application", "typed nil application", "missing binding", "nil binding", "typed nil binding", "wrong type", "factory error", "factory panic error", "factory panic value"} {
		t.Run(name, func(t *testing.T) {
			app := fakes.App(t)
			private := errors.New("synthetic private integration credential")
			var cause error
			switch name {
			case "nil application":
				app = nil
			case "typed nil application":
				var unavailable *nilIntegrationApplication
				app = unavailable
			case "missing binding":
			case "nil binding":
				app.Instance("example.registry", nil)
			case "typed nil binding":
				var unavailable *integrationRegistryFixture
				app.Instance("example.registry", unavailable)
			case "wrong type":
				app.Instance("example.registry", "synthetic private integration credential")
			case "factory error":
				cause = private
				app.Bind("example.registry", func(foundation.Application) (any, error) { return nil, private })
			case "factory panic error":
				cause = private
				app.Bind("example.registry", func(foundation.Application) (any, error) { panic(private) })
			case "factory panic value":
				app.Bind("example.registry", func(foundation.Application) (any, error) { panic("synthetic private integration credential") })
			}
			service, resolutionError := resolveIntegration[integrationRegistry](app, "example.registry")
			if service != nil || resolutionError == nil || errs.KindOf(resolutionError) != errs.Unavailable || !errs.Is(resolutionError, "access.integration.unavailable") {
				t.Fatal("broken integration resolution did not return an unavailable error")
			}
			if strings.Contains(resolutionError.Error(), "credential") {
				t.Fatal("runtime integration resolution exposed private details")
			}
			calls := 0
			failure := selectedIntegrationFailure(t, func() {
				mustRegisterIntegration[integrationRegistry](app, "example.registry", func(integrationRegistry) error {
					calls++
					return nil
				})
			})
			if calls != 0 {
				t.Fatal("broken integration reached registration")
			}
			if cause != nil && !errors.Is(failure, cause) {
				t.Fatal("integration failure lost the private factory cause")
			}
		})
	}
}

func TestSelectedIntegrationRefusesRegistrationErrorsAndPanics(t *testing.T) {
	for _, name := range []string{"error", "panic error", "panic value"} {
		t.Run(name, func(t *testing.T) {
			app := fakes.App(t)
			app.Instance("example.registry", &integrationRegistryFixture{name: "selected"})
			private := errors.New("synthetic private registration credential")
			calls := 0
			failure := selectedIntegrationFailure(t, func() {
				mustRegisterIntegration[integrationRegistry](app, "example.registry", func(integrationRegistry) error {
					calls++
					switch name {
					case "panic error":
						panic(private)
					case "panic value":
						panic("synthetic private registration credential")
					default:
						return private
					}
				})
			})
			if calls != 1 {
				t.Fatalf("registration called %d times", calls)
			}
			if name != "panic value" && !errors.Is(failure, private) {
				t.Fatal("integration failure lost the private registration cause")
			}
		})
	}
}

func selectedIntegrationFailure(t *testing.T, run func()) error {
	t.Helper()
	var failure any
	func() {
		defer func() { failure = recover() }()
		run()
	}()
	err, ok := failure.(error)
	if !ok || err == nil {
		t.Fatalf("selected integration did not refuse boot with an error: %T", failure)
	}
	var typed *errs.Error
	if !errors.As(err, &typed) || typed.Kind != errs.Unavailable || !errs.Is(err, "access.integration.unavailable") {
		t.Fatalf("unexpected integration failure type: %T", err)
	}
	encoded, marshalErr := json.Marshal(typed)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if strings.Contains(err.Error(), "credential") || strings.Contains(string(encoded), "credential") {
		t.Fatal("integration failure exposed private details")
	}
	return err
}
