package providers

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/config"
	contractsfoundation "github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/jobs"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
)

func pruningApp(t *testing.T, minutes int) (*foundation.Application, *module.Registry) {
	t.Helper()
	app, r := preparePruningApp(t, minutes)
	if err := r.Finalize(); err != nil {
		t.Fatal(err)
	}
	return app, r
}

func preparePruningApp(t *testing.T, minutes int) (*foundation.Application, *module.Registry) {
	t.Helper()
	t.Setenv("APP_KEY", "0123456789abcdef0123456789abcdef")
	cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
	cfg.Add("core.capabilities", map[string]string{})
	cfg.Add("session.lifetime", minutes)
	app := &foundation.Application{Container: foundation.NewContainer()}
	app.Instance(binding.Config, cfg)
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"core.title","summary":"core.summary"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	access := module.New([]byte(`{"schema":2,"key":"access","package":"github.com/gorazana/defender","version":"0.5.0","core":"^0.8.0","title":"access.title","summary":"access.summary"}`))
	r := module.NewRegistry(core, access)
	module.Bind(app, r)
	r.Providers(cfg)
	registerSessionPruning(app)
	return app, r
}

func pruneHandler(t *testing.T, r *module.Registry) func(context.Context, struct{}) error {
	t.Helper()
	definition, found := jobs.Jobs.Get(r, SessionPruneJob)
	if !found {
		t.Fatal("session-prune job was not declared")
	}
	handle, ok := definition.Handle.(func(context.Context, struct{}) error)
	if !ok {
		t.Fatalf("session-prune payload is not an empty struct: %T", definition.Handle)
	}
	return handle
}

func TestSessionPruneKeepsItsExecutionAndInstallationSchedule(t *testing.T) {
	_, r := pruningApp(t, 120)
	definition, found := jobs.Jobs.Get(r, SessionPruneJob)
	if !found || definition.Name != SessionPruneJob || definition.Timeout != 30*time.Minute || definition.MaxAttempts != 3 || definition.Backoff != 5*time.Minute || !definition.Unique {
		t.Fatalf("session-prune execution settings changed: %#v", definition)
	}
	_ = pruneHandler(t, r)
	task, found := jobs.Schedule.Get(r, SessionPruneJob)
	if !found || task.Name != SessionPruneJob || task.Job != SessionPruneJob || task.Cron != "41 2 * * *" || task.Per != jobs.Installation {
		t.Fatalf("session-prune installation schedule changed: %#v", task)
	}
	if len(jobs.Jobs.ByOwner(r, "access")) != 1 || len(jobs.Schedule.ByOwner(r, "access")) != 1 {
		t.Fatal("session pruning has duplicate or foreign declarations")
	}
}

type pruningOperations struct{ corecontracts.TenantOperations }

func TestSessionPruneUsesItsApplicationsConfigurationAndOperations(t *testing.T) {
	one, _ := pruningApp(t, 45)
	two, _ := pruningApp(t, 180)
	first, second := &pruningOperations{}, &pruningOperations{}
	one.Instance(corecontracts.TenantOperationsBinding, first)
	two.Instance(corecontracts.TenantOperationsBinding, second)
	for _, test := range []struct {
		app        *foundation.Application
		operations *pruningOperations
		idle       time.Duration
	}{{one, first, 45 * time.Minute}, {two, second, 180 * time.Minute}} {
		pruner, err := sessionPruner(test.app)
		if err != nil || pruner.Tenants != test.operations || pruner.Idle != test.idle || pruner.Store == nil {
			t.Fatalf("session pruning selected another application's dependencies: %#v, %v", pruner, err)
		}
	}
}

type panicLifetimeConfig struct {
	config.Config
	cause error
}

func (p *panicLifetimeConfig) GetInt(string, ...int) int { panic(p.cause) }

func TestSessionPruneRefusesUnavailableDependenciesWithoutLeakingCauses(t *testing.T) {
	private := errors.New("private tenant factory details")
	wrapped := fmt.Errorf("private config wrapper: %w", errs.New(errs.Unavailable, "sample.config_unavailable", ""))
	var nilOperations *pruningOperations
	for _, name := range []string{"missing registry", "missing operations", "wrong operations", "typed nil operations", "factory failure", "factory panic", "config panic"} {
		t.Run(name, func(t *testing.T) {
			app, r := pruningApp(t, 120)
			var want error
			switch name {
			case "missing registry":
				app.Instance("core.modules", nil)
				app.Fresh("core.modules")
			case "wrong operations":
				app.Instance(corecontracts.TenantOperationsBinding, "not operations")
			case "typed nil operations":
				app.Instance(corecontracts.TenantOperationsBinding, nilOperations)
			case "factory failure":
				want = private
				app.Bind(corecontracts.TenantOperationsBinding, func(_ contractsfoundation.Application) (any, error) { return nil, private })
			case "factory panic":
				want = private
				app.Bind(corecontracts.TenantOperationsBinding, func(_ contractsfoundation.Application) (any, error) { panic(private) })
			case "config panic":
				want = wrapped
				app.Instance(binding.Config, &panicLifetimeConfig{Config: app.MakeConfig(), cause: wrapped})
				app.Fresh(binding.Config)
				app.Instance(corecontracts.TenantOperationsBinding, &pruningOperations{})
			}
			err := pruneHandler(t, r)(context.Background(), struct{}{})
			if err == nil || errs.KindOf(err) != errs.Unavailable || want != nil && !errors.Is(err, want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("bad pruning dependency was accepted or exposed: %v", err)
			}
		})
	}
}

func TestSessionPruneCancellationPrecedesDependencyResolution(t *testing.T) {
	app, r := pruningApp(t, 120)
	app.Instance("core.modules", nil)
	app.Fresh("core.modules")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	deadline, release := context.WithDeadline(context.Background(), time.Now().Add(-time.Minute))
	defer release()
	for _, stopped := range []context.Context{ctx, deadline} {
		if err := pruneHandler(t, r)(stopped, struct{}{}); !errors.Is(err, stopped.Err()) || errs.KindOf(err) != errs.Timeout {
			t.Fatalf("stopped handler reached unavailable dependencies: %v", err)
		}
	}
	if err := pruneHandler(t, r)(nil, struct{}{}); !errs.Is(err, "access.sessions_prune.invalid_context") {
		t.Fatalf("missing context was accepted: %v", err)
	}
}

func TestSessionPruneRequiresSuccessfulFinalizationBeforeResolvingDependencies(t *testing.T) {
	for _, name := range []string{"unfinalized", "failed finalization", "late write"} {
		t.Run(name, func(t *testing.T) {
			app, r := preparePruningApp(t, 120)
			handle := pruneHandler(t, r)
			var causes []error
			code := "core.modules.not_finalized"
			switch name {
			case "unfinalized":
				if err := r.Err(); err != nil {
					t.Fatalf("prepared registry already has a failure: %v", err)
				}
			case "failed finalization":
				private := errors.New("private pruning declaration details")
				typed := errs.Wrap(private, errs.Invalid, "sample.invalid")
				outer := fmt.Errorf("private pruning wrapper: %w", typed)
				point := extension.Define("access.pruning_gate", extension.Options[string]{
					Keys:     extension.Unkeyed,
					Validate: func(string, string) error { return outer },
				})
				point.Add(module.For(app, "access"), "invalid")
				if err := r.Finalize(); !errors.Is(err, outer) {
					t.Fatalf("invalid declaration did not fail boot: %v", err)
				}
				code, causes = "core.extension.invalid_item", []error{outer, typed, private}
			case "late write":
				if err := r.Finalize(); err != nil {
					t.Fatal(err)
				}
				jobs.Schedule.Add(module.For(app, "access"), jobs.Task{Name: "access.late", Job: SessionPruneJob, Cron: "41 2 * * *", Per: jobs.Installation})
				var rejected *errs.Error
				if err := r.Err(); !errors.As(err, &rejected) || !errs.Is(err, "core.extension.finalized") {
					t.Fatalf("late contribution did not invalidate the registry: %v", err)
				}
				code, causes = "core.extension.finalized", []error{rejected}
			}

			configCalls, operationCalls := 0, 0
			app.Bind(binding.Config, func(contractsfoundation.Application) (any, error) {
				configCalls++
				return nil, errors.New("private config should not be resolved")
			})
			app.Bind(corecontracts.TenantOperationsBinding, func(contractsfoundation.Application) (any, error) {
				operationCalls++
				return nil, errors.New("private operations should not be resolved")
			})
			app.Fresh(binding.Config, corecontracts.TenantOperationsBinding)
			err := handle(context.Background(), struct{}{})
			if err == nil || errs.KindOf(err) != errs.Unavailable || !errs.Is(err, code) || strings.Contains(err.Error(), "private") {
				t.Fatalf("invalid registry was accepted or exposed: %v", err)
			}
			for _, cause := range causes {
				if !errors.Is(err, cause) {
					t.Fatalf("registry failure lost its complete cause: %v", err)
				}
			}
			if configCalls != 0 || operationCalls != 0 {
				t.Fatalf("invalid registry resolved dependencies: config=%d operations=%d", configCalls, operationCalls)
			}
		})
	}
}
