package usecases

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
)

// SessionRetention is how long ended entries stay in the sign-in history.
const SessionRetention = 90 * 24 * time.Hour

// SessionTouchInterval is how often Touch records activity: an entry's
// last_seen_at can lag the browser's last request by up to this much.
const SessionTouchInterval = time.Minute

// Session housekeeping bounds: each statement touches at most
// SessionPruneBatch entries, and one run at most SessionPruneMaxBatches
// batches per step and realm; what is left waits for the next run.
const (
	SessionPruneBatch      = 500
	SessionPruneMaxBatches = 200
	// SessionPruneTenantPage is how many tenant ids one After call lists.
	SessionPruneTenantPage = 100
)

// SessionPruneResult counts what one run changed.
type SessionPruneResult struct {
	Expired, Purged int
	// Tenants were pruned; Skipped were unavailable (suspended, outside
	// their licence or busy with a database operation) and wait for the
	// next run.
	Tenants, Skipped int
	// Truncated reports a realm that reached the batch bound.
	Truncated bool
}

// SessionPruner ends idle entries of the session index and deletes ended
// ones past the retention, on the platform and in every tenant. Each tenant
// is entered through tenancy.Tenants.Enter, which takes its operation lock
// and installs its scope.Scope; the store works in the realm of the context.
type SessionPruner struct {
	Store   contracts.SessionHousekeeping
	Tenants tenancy.Tenants // optional: platform only without it
	// Idle is the session lifetime: an open entry not seen for longer has
	// no live browser session behind it.
	Idle time.Duration
	// Retention defaults to SessionRetention.
	Retention  time.Duration
	Batch      int // defaults to SessionPruneBatch
	MaxBatches int // defaults to SessionPruneMaxBatches
	Now        func() time.Time
}

// IdleBefore is the last-seen bound below which an open entry has expired:
// the lifetime plus the Touch interval, since last_seen_at may lag the
// last request by that much.
func IdleBefore(now time.Time, idle time.Duration) time.Time {
	return now.Add(-idle - SessionTouchInterval)
}

// Prune runs once over the platform and every tenant.
func (p SessionPruner) Prune(ctx context.Context) (SessionPruneResult, error) {
	var result SessionPruneResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if p.Idle <= 0 {
		return result, fmt.Errorf("session pruning needs a positive session lifetime")
	}
	now := time.Now().UTC()
	if p.Now != nil {
		now = p.Now().UTC()
	}
	if err := p.realm(ctx, now, &result); err != nil {
		return result, err
	}
	if p.Tenants == nil {
		return result, nil
	}
	var failed []error
	for after := scope.TenantID(0); ; {
		ids, err := p.Tenants.After(ctx, after, SessionPruneTenantPage)
		if err != nil {
			return result, err
		}
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			err := p.tenant(ctx, id, now, &result)
			if skipped(err) {
				result.Skipped++
				continue
			}
			if err != nil {
				failed = append(failed, fmt.Errorf("tenant %d: %w", id, err))
				continue
			}
			result.Tenants++
		}
		if len(ids) < SessionPruneTenantPage {
			break
		}
		after = ids[len(ids)-1]
	}
	// One tenant's failure does not hold back the others; the run fails
	// afterwards so the job retries (every step is idempotent).
	return result, errors.Join(failed...)
}

// tenant prunes one tenant inside its operation; the release is deferred
// so the operation lock is returned on every path, a panic included.
func (p SessionPruner) tenant(ctx context.Context, id scope.TenantID, now time.Time, result *SessionPruneResult) error {
	scoped, release, err := p.Tenants.Enter(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	return p.realm(scoped, now, result)
}

// skipped reports a tenant Enter refused for now: suspended or outside its
// licence (Forbidden), moving or restoring (Unavailable), or deleted since
// the walk listed it (NotFound). It waits for the next run.
func skipped(err error) bool {
	var typed *errs.Error
	if !errors.As(err, &typed) {
		return false
	}
	switch typed.Kind {
	case errs.Forbidden, errs.Unavailable, errs.NotFound:
		return true
	}
	return false
}

// realm prunes the session index of the realm in ctx.
func (p SessionPruner) realm(ctx context.Context, now time.Time, result *SessionPruneResult) error {
	retention := p.Retention
	if retention <= 0 {
		retention = SessionRetention
	}
	expired, full, err := p.batches(ctx, func(limit int) (int, error) {
		return p.Store.ExpireIdle(ctx, IdleBefore(now, p.Idle), now, limit)
	})
	result.Expired += expired
	result.Truncated = result.Truncated || full
	if err != nil {
		return err
	}
	purged, full, err := p.batches(ctx, func(limit int) (int, error) {
		return p.Store.PurgeEnded(ctx, now.Add(-retention), limit)
	})
	result.Purged += purged
	result.Truncated = result.Truncated || full
	return err
}

// batches repeats step until a batch comes back short or the bound is
// reached; full reports the bound.
func (p SessionPruner) batches(ctx context.Context, step func(limit int) (int, error)) (total int, full bool, err error) {
	batch, most := p.Batch, p.MaxBatches
	if batch <= 0 {
		batch = SessionPruneBatch
	}
	if most <= 0 {
		most = SessionPruneMaxBatches
	}
	for range most {
		if err := ctx.Err(); err != nil {
			return total, false, err
		}
		n, err := step(batch)
		total += n
		if err == nil {
			err = ctx.Err()
		}
		if err != nil || n < batch {
			return total, false, err
		}
	}
	return total, true, nil
}
