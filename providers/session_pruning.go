package providers

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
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
func sessionLifetime() time.Duration {
	return time.Duration(facades.Config().GetInt("session.lifetime", 120)) * time.Minute
}

// sessionPruner builds the pruning use case. The job only runs under the
// Jobs worker, whose provider requires the tenancy operations binding, so
// a binding that does not resolve is a fault: the run fails (and retries)
// rather than pruning the platform alone and reporting success.
func sessionPruner(run corecontracts.JobRun) (usecases.SessionPruner, error) {
	operations, err := facades.Resolve[corecontracts.TenantOperations](corecontracts.TenantOperationsBinding)
	if err != nil {
		return usecases.SessionPruner{}, fmt.Errorf("session pruning needs tenant operations: %w", err)
	}
	pruner := usecases.SessionPruner{Store: security.Store(), Tenants: operations, Idle: sessionLifetime()}
	if run != nil {
		pruner.Cancelled = run.Cancelled
	}
	return pruner, nil
}

// HandleSessionPrune is the access.sessions_prune handler.
func HandleSessionPrune(ctx context.Context, run corecontracts.JobRun) error {
	pruner, err := sessionPruner(run)
	if err != nil {
		if run != nil {
			_ = run.Stage(ctx, "pruned", map[string]string{"tenancy": "unavailable"})
		}
		return err
	}
	result, err := pruner.Prune(ctx)
	if errors.Is(err, usecases.ErrSessionPruneCancelled) {
		err = corecontracts.ErrJobCancelled
	}
	if run != nil {
		facts := map[string]string{"expired": strconv.Itoa(result.Expired), "purged": strconv.Itoa(result.Purged),
			"tenants": strconv.Itoa(result.Tenants), "skipped": strconv.Itoa(result.Skipped), "truncated": strconv.FormatBool(result.Truncated)}
		if stageErr := run.Stage(ctx, "pruned", facts); err == nil {
			err = stageErr
		}
	}
	return err
}

// registerSessionPruning declares the job and its nightly schedule. One
// platform run covers every tenant: the use case enters each through
// TenantOperations (operation lock and tenant scope), so a tenant cannot
// switch off the expiry of its own stale sessions.
func registerSessionPruning() {
	module.JobTypes("access", corecontracts.JobDefinition{Type: SessionPruneJob, Version: 1, Timeout: 30 * time.Minute, MaxAttempts: 3,
		Backoff: 5 * time.Minute, Concurrency: corecontracts.JobConcurrencyType, Handle: HandleSessionPrune})
	module.ScheduledTasks("access", corecontracts.ScheduledTask{Key: SessionPruneJob, Job: SessionPruneJob, Cron: "41 2 * * *", Scope: corecontracts.SchedulePlatform, Enabled: true})
}
