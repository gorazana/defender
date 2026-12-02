package usecases

import (
	"context"
	"errors"
	"fmt"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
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
// is entered through TenantOperations, which acquires its operation lock
// and installs its scope.Scope; the store works in the realm of the context.
type SessionPruner struct {
	Store   contracts.SessionHousekeeping
	Tenants corecontracts.TenantOperations // optional: platform only without it
	// Idle is the session lifetime: an open entry not seen for longer has
	// no live browser session behind it.
	Idle time.Duration
	// Retention defaults to SessionRetention.
	Retention  time.Duration
	Batch      int // defaults to SessionPruneBatch
	MaxBatches int // defaults to SessionPruneMaxBatches
	Now        func() time.Time
	// Cancelled is checked between realms (optional).
	Cancelled func(ctx context.Context) bool
}

// ErrSessionPruneCancelled is returned when Cancelled stopped a run.
var ErrSessionPruneCancelled = errors.New("session pruning was cancelled")

// IdleBefore is the last-seen bound below which an open entry has expired:
// the lifetime plus the Touch interval, since last_seen_at may lag the
// last request by that much.
func IdleBefore(now time.Time, idle time.Duration) time.Time {
	return now.Add(-idle - SessionTouchInterval)
}

// Prune runs once over the platform and every tenant.
func (p SessionPruner) Prune(ctx context.Context) (SessionPruneResult, error) {
	var result SessionPruneResult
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
	ids, err := p.Tenants.Tenants(ctx)
	if err != nil {
		return result, err
	}
	var failed []error
	for _, id := range ids {
		if p.Cancelled != nil && p.Cancelled(ctx) {
			return result, ErrSessionPruneCancelled
		}
		err := p.tenant(ctx, id, now, &result)
		if errors.Is(err, corecontracts.ErrTenantUnavailable) {
			result.Skipped++
			continue
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("tenant %d: %w", id, err))
			continue
		}
		result.Tenants++
	}
	// One tenant's failure does not hold back the others; the run fails
	// afterwards so the job retries (every step is idempotent).
	return result, errors.Join(failed...)
}

// tenant prunes one tenant inside its operation; the release is deferred
// so the operation lock is returned on every path, a panic included.
func (p SessionPruner) tenant(ctx context.Context, id uint, now time.Time, result *SessionPruneResult) error {
	scoped, release, err := p.Tenants.EnterTenant(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	return p.realm(scoped, now, result)
}

// realm prunes the session index of the realm in ctx.
func (p SessionPruner) realm(ctx context.Context, now time.Time, result *SessionPruneResult) error {
	retention := p.Retention
	if retention <= 0 {
		retention = SessionRetention
	}
	expired, full, err := p.batches(func(limit int) (int, error) {
		return p.Store.ExpireIdle(ctx, IdleBefore(now, p.Idle), now, limit)
	})
	result.Expired += expired
	result.Truncated = result.Truncated || full
	if err != nil {
		return err
	}
	purged, full, err := p.batches(func(limit int) (int, error) {
		return p.Store.PurgeEnded(ctx, now.Add(-retention), limit)
	})
	result.Purged += purged
	result.Truncated = result.Truncated || full
	return err
}

// batches repeats step until a batch comes back short or the bound is
// reached; full reports the bound.
func (p SessionPruner) batches(step func(limit int) (int, error)) (total int, full bool, err error) {
	batch, most := p.Batch, p.MaxBatches
	if batch <= 0 {
		batch = SessionPruneBatch
	}
	if most <= 0 {
		most = SessionPruneMaxBatches
	}
	for range most {
		n, err := step(batch)
		total += n
		if err != nil || n < batch {
			return total, false, err
		}
	}
	return total, true, nil
}
