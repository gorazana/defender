package fixture

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/jobs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/providers"
	"github.com/gorazana/defender/usecases"
)

// fill inserts n entries for user into table (tenant 0: the platform):
// a quarter open and seen recently, a quarter open and idle for days, a
// quarter ended within the retention and a quarter ended long before it.
func fill(t *testing.T, table string, tenant, user uint, prefix string, n int, now time.Time) {
	t.Helper()
	const chunk = 500
	for start := 0; start < n; start += chunk {
		var rows []string
		var args []any
		for i := start; i < min(start+chunk, n); i++ {
			seen, ended := now.Add(-time.Duration(i%60)*time.Minute), any(nil)
			var reason any
			switch i % 4 {
			case 1:
				seen = now.Add(-time.Duration(2+i%20) * 24 * time.Hour)
			case 2:
				seen = now.Add(-time.Duration(1+i%80) * 24 * time.Hour)
				ended, reason = seen.UnixMilli(), contracts.EndedSignedOut
			case 3:
				seen = now.Add(-time.Duration(95+i%200) * 24 * time.Hour)
				ended, reason = seen.UnixMilli(), contracts.EndedSignedOut
			}
			id := fmt.Sprintf("%s%08d", prefix, i)
			if tenant == 0 {
				rows = append(rows, "(?,?,?,?,?,?,?,?)")
				args = append(args, id, user, "Firefox · Linux", "192.0.2.1", seen.UnixMilli(), seen.UnixMilli(), ended, reason)
			} else {
				rows = append(rows, "(?,?,?,?,?,?,?,?,?)")
				args = append(args, tenant, id, user, "Firefox · Linux", "192.0.2.1", seen.UnixMilli(), seen.UnixMilli(), ended, reason)
			}
		}
		columns := "id,user_id,device,address,created_at,last_seen_at,ended_at,ended_reason"
		if tenant != 0 {
			columns = "tenant_id," + columns
		}
		if _, err := facades.Orm().Query().Exec("INSERT INTO "+table+" ("+columns+") VALUES "+strings.Join(rows, ","), args...); err != nil {
			t.Fatal(err)
		}
	}
}

func plan(t *testing.T, statement string, args ...any) string {
	t.Helper()
	prefix := "EXPLAIN QUERY PLAN "
	if facades.Config().GetString("database.default") == "postgres" {
		prefix = "EXPLAIN "
	}
	var rows []map[string]any
	if err := facades.Orm().Query().Raw(prefix+statement, args...).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range rows {
		for _, key := range []string{"detail", "QUERY PLAN"} {
			if v, ok := row[key]; ok {
				out = append(out, strings.TrimSpace(fmt.Sprint(v)))
			}
		}
	}
	return strings.Join(out, " | ")
}

// Measure seeds a large session history (perRealm entries on the platform
// and in each of the two tenants) and reports the old sign-in-time delete,
// the query plans, a full job run and the Sessions tab.
func Measure(t *testing.T, dsn string, perRealm int) {
	Configure(t, dsn)
	w := Boot(t)
	now := time.Now().UTC()
	fill(t, "account_sessions", 0, w.Platform, "p", perRealm, now)
	for i, tenant := range w.Tenants {
		fill(t, "member_account_sessions", tenant, w.Owners[i], "t", perRealm, now)
	}
	_, _ = facades.Orm().Query().Exec("ANALYZE") // fresh statistics for the plans
	retention := now.Add(-usecases.SessionRetention).UnixMilli()
	idle := usecases.IdleBefore(now, 120*time.Minute).UnixMilli()
	t.Logf("driver %s, %d entries per realm (platform + 2 tenants)", facades.Config().GetString("database.default"), perRealm)
	t.Logf("plan, expire (platform): %s", plan(t, "SELECT id FROM account_sessions WHERE ended_at IS NULL AND last_seen_at < ? LIMIT 500", idle))
	t.Logf("plan, purge (platform): %s", plan(t, "SELECT id FROM account_sessions WHERE ended_at IS NOT NULL AND ended_at < ? LIMIT 500", retention))
	t.Logf("plan, expire (tenant): %s", plan(t, "SELECT id FROM member_account_sessions WHERE tenant_id = ? AND ended_at IS NULL AND last_seen_at < ? LIMIT 500", w.Tenants[0], idle))
	t.Logf("plan, own idle (Sessions tab): %s", plan(t, "SELECT id FROM account_sessions WHERE user_id = ? AND ended_at IS NULL AND last_seen_at < ?", w.Platform, idle))

	// Before PERF-02, every sign-in ran this unbounded delete first; the
	// first one after a quiet period removed the whole backlog.
	var backlog int64
	_ = facades.Orm().Query().Raw("SELECT COUNT(*) FROM account_sessions WHERE ended_at IS NOT NULL AND ended_at < ?", retention).Scan(&backlog)
	start := time.Now()
	if _, err := facades.Orm().Query().Exec("DELETE FROM account_sessions WHERE ended_at IS NOT NULL AND ended_at < ?", retention); err != nil {
		t.Fatal(err)
	}
	t.Logf("old sign-in delete: %d rows in %v (inside the sign-in request)", backlog, time.Since(start))
	fill(t, "account_sessions", 0, w.Platform, "q", perRealm, now) // restore a backlog
	store := repositories.AccountStore{}
	var starts []time.Duration
	for i := range 15 {
		start := time.Now()
		if err := store.Start(t.Context(), contracts.AccountSession{ID: fmt.Sprintf("start-%02d", i), UserID: w.Platform, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		starts = append(starts, time.Since(start))
	}
	t.Logf("sign-in Start now (no delete), 15 runs: %v", starts)

	registry, err := module.Of(w.App)
	if err != nil {
		t.Fatal(err)
	}
	definition, found := jobs.Jobs.Get(registry, providers.SessionPruneJob)
	if !found {
		t.Fatal("access.sessions_prune is not declared")
	}
	handle, ok := definition.Handle.(func(context.Context, struct{}) error)
	if !ok {
		t.Fatalf("access.sessions_prune has an invalid handler: %T", definition.Handle)
	}
	for pass := 1; pass <= 3; pass++ {
		start := time.Now()
		if err := handle(t.Context(), struct{}{}); err != nil {
			t.Fatal(err)
		}
		t.Logf("job run %d: %v", pass, time.Since(start))
		if pass == 1 {
			// Steady state: few rows match, so the index pays.
			_, _ = facades.Orm().Query().Exec("ANALYZE")
			t.Logf("plan after the run, expire (platform): %s", plan(t, "SELECT id FROM account_sessions WHERE ended_at IS NULL AND last_seen_at < ? LIMIT 500", idle))
			t.Logf("plan after the run, purge (tenant): %s", plan(t, "SELECT id FROM member_account_sessions WHERE tenant_id = ? AND ended_at IS NOT NULL AND ended_at < ? LIMIT 500", w.Tenants[0], retention))
		}
	}
	var samples []time.Duration
	for range 15 {
		start := time.Now()
		w.Browser.Page("/account")
		samples = append(samples, time.Since(start))
	}
	t.Logf("/account (Sessions tab), 15 requests: %v", samples)
}
