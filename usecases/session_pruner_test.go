package usecases_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/usecases"
)

// memorySessions is an in-memory session index with one realm per tenant
// scope (0 is the platform). Like the SQL adapter, it works only in the
// realm of the context and touches at most limit entries per call.
type memorySessions struct {
	realms map[uint][]contracts.AccountSession
	calls  []string
	fail   uint // tenant whose store fails (0: none)
}

func realmOf(ctx context.Context) uint {
	if tenant := scope.From(ctx).Tenant; tenant != 0 {
		return uint(tenant)
	}
	return 0
}

func (m *memorySessions) ExpireIdle(ctx context.Context, idleBefore, now time.Time, limit int) (int, error) {
	realm := realmOf(ctx)
	m.calls = append(m.calls, "expire")
	if m.fail != 0 && realm == m.fail {
		return 0, errors.New("store unavailable")
	}
	n := 0
	for i, s := range m.realms[realm] {
		if n == limit {
			break
		}
		if s.EndedAt == nil && s.LastSeenAt.Before(idleBefore) {
			at := now
			m.realms[realm][i].EndedAt, m.realms[realm][i].EndedReason = &at, contracts.EndedExpired
			n++
		}
	}
	return n, nil
}

func (m *memorySessions) PurgeEnded(ctx context.Context, endedBefore time.Time, limit int) (int, error) {
	realm := realmOf(ctx)
	m.calls = append(m.calls, "purge")
	kept, n := m.realms[realm][:0], 0
	for _, s := range m.realms[realm] {
		if n < limit && s.EndedAt != nil && s.EndedAt.Before(endedBefore) {
			n++
			continue
		}
		kept = append(kept, s)
	}
	m.realms[realm] = kept
	return n, nil
}

// fakeOperations enters tenants like Tenancy: it holds a lock per tenant
// until release, installs the scope, and refuses unavailable tenants. Only
// After and Enter of tenancy.Tenants are used by the pruner.
type fakeOperations struct {
	tenancy.Tenants
	ids         []uint
	unavailable uint
	held        map[uint]bool
	entered     []uint
	pages       int
}

func (f *fakeOperations) After(_ context.Context, after scope.TenantID, limit int) ([]scope.TenantID, error) {
	f.pages++
	var out []scope.TenantID
	for _, id := range f.ids {
		if scope.TenantID(id) > after && len(out) < limit {
			out = append(out, scope.TenantID(id))
		}
	}
	return out, nil
}

func (f *fakeOperations) Enter(ctx context.Context, tenant scope.TenantID) (context.Context, func(), error) {
	id := uint(tenant)
	if id == f.unavailable {
		return nil, nil, errs.New(errs.Forbidden, "tenancy.tenant.suspended", "core.errors.forbidden")
	}
	if f.held[id] {
		return nil, nil, errors.New("lock already held")
	}
	f.held[id] = true
	f.entered = append(f.entered, id)
	return scope.WithTenant(ctx, scope.TenantID(id)), func() { f.held[id] = false }, nil
}

var pruneNow = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

func entry(id string, lastSeen time.Duration, ended *time.Duration) contracts.AccountSession {
	s := contracts.AccountSession{ID: id, UserID: 1, CreatedAt: pruneNow.Add(-lastSeen - time.Hour), LastSeenAt: pruneNow.Add(-lastSeen)}
	if ended != nil {
		at := pruneNow.Add(-*ended)
		s.EndedAt, s.EndedReason = &at, contracts.EndedSignedOut
	}
	return s
}

func ago(d time.Duration) *time.Duration { return &d }

func sessionSet(realm string) []contracts.AccountSession {
	return []contracts.AccountSession{
		entry(realm+"-active", 5*time.Minute, nil),
		// Within the lifetime plus the one-minute Touch lag: still open.
		entry(realm+"-edge", 120*time.Minute+30*time.Second, nil),
		entry(realm+"-idle", 3*time.Hour, nil),
		entry(realm+"-idle-old", 200*24*time.Hour, nil),
		entry(realm+"-ended-recent", 89*24*time.Hour, ago(89*24*time.Hour)),
		entry(realm+"-ended-old", 91*24*time.Hour, ago(91*24*time.Hour)),
	}
}

func ids(sessions []contracts.AccountSession, open bool) []string {
	out := []string{}
	for _, s := range sessions {
		if (s.EndedAt == nil) == open {
			out = append(out, s.ID)
		}
	}
	slices.Sort(out)
	return out
}

// PERF-02: idle entries end as "expired" and ended entries past the
// retention are deleted, in the platform realm and inside every tenant.
func TestSessionPrunerExpiresIdleAndPurgesOldInEveryRealm(t *testing.T) {
	store := &memorySessions{realms: map[uint][]contracts.AccountSession{0: sessionSet("p"), 7: sessionSet("a"), 9: sessionSet("b")}}
	operations := &fakeOperations{ids: []uint{7, 9}, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: 120 * time.Minute, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Per realm: two idle entries expire (the one idle 200 days is ended now
	// and kept for the retention); one ended entry is past the retention.
	if result.Expired != 6 || result.Purged != 3 || result.Tenants != 2 || result.Skipped != 0 || result.Truncated {
		t.Fatalf("result = %+v", result)
	}
	for realm, prefix := range map[uint]string{0: "p", 7: "a", 9: "b"} {
		sessions := store.realms[realm]
		if got := ids(sessions, true); !slices.Equal(got, []string{prefix + "-active", prefix + "-edge"}) {
			t.Fatalf("realm %d open = %v", realm, got)
		}
		if got := ids(sessions, false); !slices.Equal(got, []string{prefix + "-ended-recent", prefix + "-idle", prefix + "-idle-old"}) {
			t.Fatalf("realm %d ended = %v", realm, got)
		}
		for _, s := range sessions {
			if (s.ID == prefix+"-idle" || s.ID == prefix+"-idle-old") && (s.EndedReason != contracts.EndedExpired || !s.EndedAt.Equal(pruneNow)) {
				t.Fatalf("realm %d %s = %+v", realm, s.ID, s)
			}
		}
	}
	if !slices.Equal(operations.entered, []uint{7, 9}) || operations.held[7] || operations.held[9] {
		t.Fatalf("tenants entered %v, still held %v", operations.entered, operations.held)
	}

	// A second run finds nothing; a later clock purges the expired entries
	// once they are past the retention.
	if again, err := pruner.Prune(context.Background()); err != nil || again.Expired != 0 || again.Purged != 0 {
		t.Fatalf("second run = %+v, %v", again, err)
	}
	pruner.Now = func() time.Time { return pruneNow.Add(usecases.SessionRetention + time.Minute) }
	later, err := pruner.Prune(context.Background())
	if err != nil || later.Expired != 6 || later.Purged != 9 {
		t.Fatalf("later run = %+v, %v", later, err)
	}
}

// Batches are bounded: a backlog larger than Batch × MaxBatches is left for
// the next run and reported as truncated.
func TestSessionPrunerWorksInBoundedBatches(t *testing.T) {
	store := &memorySessions{realms: map[uint][]contracts.AccountSession{}}
	for range 25 {
		store.realms[0] = append(store.realms[0], entry("idle", 5*time.Hour, nil))
	}
	pruner := usecases.SessionPruner{Store: store, Idle: time.Hour, Batch: 4, MaxBatches: 3, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(context.Background())
	if err != nil || result.Expired != 12 || !result.Truncated {
		t.Fatalf("first run = %+v, %v", result, err)
	}
	expires := 0
	for _, c := range store.calls {
		if c == "expire" {
			expires++
		}
	}
	if expires != 3 {
		t.Fatalf("expire statements = %d, want 3", expires)
	}
	result, _ = pruner.Prune(context.Background())
	if result.Expired != 12 || !result.Truncated {
		t.Fatalf("second run = %+v", result)
	}
	result, _ = pruner.Prune(context.Background())
	if result.Expired != 1 || result.Truncated {
		t.Fatalf("third run = %+v", result)
	}
}

// An unavailable tenant is skipped; a failing tenant does not hold back the
// others, and the run reports the failure so the job retries.
func TestSessionPrunerSkipsUnavailableAndContinuesAfterFailure(t *testing.T) {
	store := &memorySessions{realms: map[uint][]contracts.AccountSession{0: sessionSet("p"), 3: sessionSet("c"), 4: sessionSet("d"), 5: sessionSet("e")}, fail: 4}
	operations := &fakeOperations{ids: []uint{3, 4, 5}, unavailable: 3, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: 2 * time.Hour, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(context.Background())
	if err == nil || result.Skipped != 1 || result.Tenants != 1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if got := ids(store.realms[3], true); len(got) != 4 {
		t.Fatalf("the unavailable tenant was changed: %v", got)
	}
	if got := ids(store.realms[5], true); len(got) != 2 || operations.held[4] || operations.held[5] {
		t.Fatalf("tenant 5 open = %v, held %v", got, operations.held)
	}
}

func TestSessionPrunerStopsWhenCancelledAndNeedsALifetime(t *testing.T) {
	store := &memorySessions{realms: map[uint][]contracts.AccountSession{0: sessionSet("p"), 1: sessionSet("a")}}
	operations := &fakeOperations{ids: []uint{1}, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: time.Hour, Now: func() time.Time { return pruneNow }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pruner.Prune(ctx); !errors.Is(err, context.Canceled) || len(operations.entered) != 0 {
		t.Fatalf("cancelled run = %v, entered %v", err, operations.entered)
	}
	if _, err := (usecases.SessionPruner{Store: store}).Prune(context.Background()); err == nil {
		t.Fatal("a run without a session lifetime was accepted")
	}
}

// fakeIndex records EndIdle for the Overview test.
type fakeIndex struct {
	contracts.AccountSessions
	idleBefore time.Time
	user       uint
}

func (f *fakeIndex) EndIdle(_ context.Context, userID uint, idleBefore, _ time.Time) (int, error) {
	f.user, f.idleBefore = userID, idleBefore
	return 1, nil
}
func (f *fakeIndex) Sessions(context.Context, uint, bool, int) ([]contracts.AccountSession, error) {
	return nil, nil
}

// The Sessions tab ends the person's own idle entries before listing, so an
// expired browser is never shown as signed in between pruning runs.
func TestOverviewEndsOwnIdleEntriesFirst(t *testing.T) {
	index := &fakeIndex{}
	devices := &usecases.Devices{Store: index, Current: func(context.Context) string { return "" }, Now: func() time.Time { return pruneNow }, Idle: 30 * time.Minute}
	if _, _, _, err := devices.Overview(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if index.user != 42 || !index.idleBefore.Equal(pruneNow.Add(-31*time.Minute)) {
		t.Fatalf("EndIdle(%d, %v)", index.user, index.idleBefore)
	}
}

// panickingSessions panics inside one tenant's batch.
type panickingSessions struct{ memorySessions }

func (p *panickingSessions) ExpireIdle(ctx context.Context, idleBefore, now time.Time, limit int) (int, error) {
	if realmOf(ctx) != 0 {
		panic("store panicked")
	}
	return p.memorySessions.ExpireIdle(ctx, idleBefore, now, limit)
}

// PERF-03 review: a panic during a tenant's batch still returns the
// tenant's operation lock.
func TestSessionPrunerReleasesTheTenantLockOnPanic(t *testing.T) {
	store := &panickingSessions{memorySessions{realms: map[uint][]contracts.AccountSession{}}}
	operations := &fakeOperations{ids: []uint{7}, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: time.Hour, Now: func() time.Time { return pruneNow }}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected the store's panic")
			}
		}()
		_, _ = pruner.Prune(context.Background())
	}()
	if operations.held[7] {
		t.Fatal("tenant 7's operation lock is still held after the panic")
	}
}

// The pruner walks every tenant in pages of tenancy.Tenants.After, each
// once, ascending.
func TestSessionPrunerWalksEveryTenantPage(t *testing.T) {
	store := &memorySessions{realms: map[uint][]contracts.AccountSession{}}
	var ids []uint
	for id := uint(1); id <= usecases.SessionPruneTenantPage*2+5; id++ {
		ids = append(ids, id)
	}
	operations := &fakeOperations{ids: ids, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: time.Hour, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(context.Background())
	if err != nil || result.Tenants != len(ids) || operations.pages != 3 {
		t.Fatalf("result = %+v, %v, pages %d", result, err, operations.pages)
	}
	if !slices.Equal(operations.entered, ids) {
		t.Fatalf("entered %v", operations.entered)
	}
}
