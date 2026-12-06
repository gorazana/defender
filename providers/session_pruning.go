package providers

import (
	"context"
	"time"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/config"
	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/jobs"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// SessionPruneJob is the job type (and scheduled task key) that keeps the
// session index current: it ends entries idle past the session lifetime and
// deletes ended entries older than usecases.SessionRetention, on the
// platform and in every tenant.
const SessionPruneJob = "access.sessions_prune"

// sessionLifetime is the configured session lifetime (SESSION_LIFETIME,
// minutes), the idle limit of the session index.
func sessionLifetime(cfg config.Config) time.Duration {
	return time.Duration(cfg.GetInt("session.lifetime", 120)) * time.Minute
}

// sessionPruner builds the pruning use case. The job only runs under the
// Jobs worker, whose provider requires the tenancy operations binding, so
// a binding that does not resolve is a fault: the run fails (and retries)
// rather than pruning the platform alone and reporting success.
func sessionPruner(app foundation.Application) (usecases.SessionPruner, error) {
	registry, err := module.Of(app)
	if err != nil {
		return usecases.SessionPruner{}, err
	}
	if _, err := registry.Observe(); err != nil {
		return usecases.SessionPruner{}, integrationFailure("core.modules", err)
	}
	cfg, err := resolveIntegration[config.Config](app, binding.Config)
	if err != nil {
		return usecases.SessionPruner{}, err
	}
	operations, err := resolveIntegration[corecontracts.TenantOperations](app, corecontracts.TenantOperationsBinding)
	if err != nil {
		return usecases.SessionPruner{}, err
	}
	return usecases.SessionPruner{Store: security.Store(), Tenants: operations, Idle: sessionLifetime(cfg)}, nil
}

func pruneSessions(app foundation.Application, ctx context.Context) (err error) {
	defer func() {
		if failure := recover(); failure != nil {
			const code = "access.sessions_prune.failed"
			err = errs.New(errs.Internal, code, "")
			if cause, ok := failure.(error); ok {
				err = errs.Wrap(cause, errs.KindOf(cause), code)
			}
		}
	}()
	if ctx == nil {
		return errs.New(errs.Invalid, "access.sessions_prune.invalid_context", "")
	}
	if err := ctx.Err(); err != nil {
		return errs.Wrap(err, errs.Timeout, "")
	}
	pruner, err := sessionPruner(app)
	if err != nil {
		return err
	}
	_, err = pruner.Prune(ctx)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		return nil
	}
	return errs.Wrap(err, errs.KindOf(err), errs.CodeOf(err))
}

// registerSessionPruning declares the job and its nightly schedule. One
// platform run covers every tenant: the use case enters each through
// TenantOperations (operation lock and tenant scope), so a tenant cannot
// switch off the expiry of its own stale sessions.
func registerSessionPruning(app foundation.Application) {
	r := module.For(app, "access")
	jobs.Jobs.Add(r, jobs.Definition{Name: SessionPruneJob, Timeout: 30 * time.Minute, MaxAttempts: 3,
		Backoff: 5 * time.Minute, Unique: true, Handle: jobs.Handler(func(ctx context.Context, _ struct{}) error {
			return pruneSessions(app, ctx)
		})})
	jobs.Schedule.Add(r, jobs.Task{Name: SessionPruneJob, Job: SessionPruneJob, Cron: "41 2 * * *", Per: jobs.Installation})
}
