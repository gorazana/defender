// Package fixture runs the PERF-02 session pruning scenario on SQLite or,
// given a disposable PostgreSQL URL, on PostgreSQL.
package fixture

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	accessfixture "app/tests/packages/access/feature/fixture"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/providers"
	"github.com/gorazana/defender/usecases"
)

const password = "Synthetic-pruning-fixture-604!"

// Configure points the application at a fresh SQLite landlord store, or at
// the disposable PostgreSQL database in dsn.
func Configure(t *testing.T, dsn string) {
	t.Helper()
	cfg := facades.Config()
	dir := t.TempDir()
	set := func(values map[string]any) {
		for k, v := range values {
			old := cfg.Get(k)
			cfg.Add(k, v)
			t.Cleanup(func() { cfg.Add(k, old) })
		}
	}
	set(map[string]any{"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(dir, "landlord.sqlite"), "session.default": "file", "session.files": filepath.Join(dir, "sessions"), "session.gc_interval": -1, "session.lifetime": 120, "hashing.bcrypt.rounds": 4, "AUTH_SEED_EMAIL": "platform@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Platform", "TENANT_SHARED_CONNECTION": "sqlite", "TENANT_LOCK_DIRECTORY": filepath.Join(dir, "locks"), "TENANT_SQLITE_DATABASES": 0, "filesystems.disks.local.root": filepath.Join(dir, "disk"), "DOCUMENTATION_BACKGROUND": false})
	if dsn == "" {
		return
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Scheme != "postgres" || parsed.User == nil {
		t.Fatal("invalid disposable PostgreSQL URL")
	}
	secret, _ := parsed.User.Password()
	port := parsed.Port()
	if port == "" {
		port = "5432"
	}
	ssl := parsed.Query().Get("sslmode")
	if ssl == "" {
		ssl = "disable"
	}
	set(map[string]any{"labels.product": "", "database.default": "postgres", "database.connections.postgres.host": parsed.Hostname(), "database.connections.postgres.port": port, "database.connections.postgres.database": strings.TrimPrefix(parsed.Path, "/"), "database.connections.postgres.username": parsed.User.Username(), "database.connections.postgres.password": secret, "database.connections.postgres.sslmode": ssl, "TENANT_SHARED_CONNECTION": "postgres"})
}

// World is a booted application with the platform and two tenants, each
// with one account.
type World struct {
	Browser    *featuretest.Client
	Operations corecontracts.TenantOperations
	Platform   uint
	Tenants    [2]uint
	Owners     [2]uint
}

// Boot migrates and seeds the configured store and creates two tenants.
func Boot(t *testing.T) World {
	t.Helper()
	app := accessfixture.Boot(t)
	for _, cmd := range []string{"migrate", "db:seed"} {
		if err := app.MakeArtisan().Call(cmd); err != nil {
			t.Fatal(cmd, err)
		}
	}
	w := World{Browser: featuretest.New(t, app.MakeRoute(), "localhost")}
	w.Browser.Login("platform@example.test", password)
	var platform []uint
	if err := facades.Orm().Query().Table("users").Where("email = ?", "platform@example.test").Pluck("id", &platform); err != nil || len(platform) != 1 {
		t.Fatal("platform account", platform, err)
	}
	w.Platform = platform[0]
	operations, err := facades.Resolve[corecontracts.TenantOperations](corecontracts.TenantOperationsBinding)
	if err != nil {
		t.Fatal(err)
	}
	w.Operations = operations
	owners, _ := facades.Resolve[corecontracts.TenantAccounts](corecontracts.TenantAccountsBinding)
	run := time.Now().UnixNano() % 1000000000
	for i := range w.Tenants {
		slug := fmt.Sprintf("prune-%d-%d", i, run)
		tenant := featuretest.ID(w.Browser.JSON("POST", "/api/admin/tenants", map[string]any{"name": slug, "slug": slug}, 201)["tenant"])
		if err := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); err != nil {
			t.Fatal(err)
		}
		w.Tenants[i] = tenant
		w.InTenant(t, tenant, func(ctx context.Context) {
			if w.Owners[i], _, err = owners.ProvisionOwner(ctx, corecontracts.TenantOwnerInput{Name: "Owner", Email: "owner@example.test", Password: password}); err != nil {
				t.Fatal(err)
			}
		})
	}
	return w
}

// InTenant runs fn inside the tenant's operation lock and scope.
func (w World) InTenant(t *testing.T, tenant uint, fn func(ctx context.Context)) {
	t.Helper()
	ctx, release, err := w.Operations.EnterTenant(t.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fn(ctx)
}

// Seed writes the realm's entries through the store: "active" (seen five
// minutes ago), "idle" (three hours), "ended-recent" (ended 10 days ago)
// and "ended-old" (ended 91 days ago). Every realm uses the same IDs.
func Seed(t *testing.T, ctx context.Context, user uint, now time.Time) {
	t.Helper()
	store := repositories.AccountStore{}
	for _, s := range []struct {
		id          string
		seen, ended time.Duration
	}{{"active", 5 * time.Minute, 0}, {"idle", 3 * time.Hour, 0}, {"ended-recent", 10 * 24 * time.Hour, 10 * 24 * time.Hour}, {"ended-old", 91 * 24 * time.Hour, 91 * 24 * time.Hour}} {
		if err := store.Start(ctx, contracts.AccountSession{ID: s.id, UserID: user, Device: "Firefox · Linux", Address: "192.0.2.1", CreatedAt: now.Add(-s.seen)}); err != nil {
			t.Fatal(s.id, err)
		}
		if s.ended > 0 {
			if ok, err := store.End(ctx, user, s.id, contracts.EndedSignedOut, now.Add(-s.ended)); !ok || err != nil {
				t.Fatal(s.id, ok, err)
			}
		}
	}
}

// Row is one stored entry, read outside any realm for assertions.
type Row struct {
	ID          string  `gorm:"column:id"`
	EndedReason *string `gorm:"column:ended_reason"`
}

// State lists a realm's entries as "id:reason" ("id:open"), sorted; tenant
// 0 is the platform.
func State(t *testing.T, tenant uint) []string {
	t.Helper()
	query := facades.Orm().Query().Table("account_sessions")
	if tenant != 0 {
		query = facades.Orm().Query().Table("member_account_sessions").Where("tenant_id = ?", tenant)
	}
	var rows []Row
	if err := query.Select("id", "ended_reason").Find(&rows); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, r := range rows {
		reason := "open"
		if r.EndedReason != nil {
			reason = *r.EndedReason
		}
		out = append(out, r.ID+":"+reason)
	}
	slices.Sort(out)
	return out
}

type jobRun struct{ facts map[string]string }

func (*jobRun) ID() string                     { return "test" }
func (*jobRun) Attempt() int                   { return 1 }
func (*jobRun) RequestedBy() uint              { return 0 }
func (*jobRun) Payload(any) error              { return nil }
func (*jobRun) Cancelled(context.Context) bool { return false }
func (r *jobRun) Stage(_ context.Context, _ string, facts map[string]string) error {
	r.facts = facts
	return nil
}

// Run is the whole scenario.
func Run(t *testing.T, dsn string) {
	Configure(t, dsn)
	w := Boot(t)
	now := time.Now().UTC()
	idleBefore := usecases.IdleBefore(now, 120*time.Minute)
	retention := now.Add(-usecases.SessionRetention)
	store := repositories.AccountStore{}
	all := []string{"active:open", "ended-old:signed_out", "ended-recent:signed_out", "idle:open"}

	// Both realms carry the pruning index.
	for table, columns := range map[string][]string{"account_sessions": {"ended_at", "last_seen_at"}, "member_account_sessions": {"tenant_id", "ended_at", "last_seen_at"}} {
		schema := facades.Schema()
		if ok, err := coredatabase.IndexExists(schema, table, coredatabase.IndexName(schema, table, columns...)); err != nil || !ok {
			t.Fatalf("%s pruning index: %v %v", table, ok, err)
		}
	}

	// The signed-in browser's own platform entry is left out of comparisons.
	signedIn := State(t, 0)
	platform := func() []string {
		return slices.DeleteFunc(State(t, 0), func(row string) bool { return slices.Contains(signedIn, row) })
	}

	// Repository, platform realm: bounded batches, never a tenant's rows.
	Seed(t, t.Context(), w.Platform, now)
	for i, tenant := range w.Tenants {
		w.InTenant(t, tenant, func(ctx context.Context) { Seed(t, ctx, w.Owners[i], now) })
	}
	if n, err := store.ExpireIdle(t.Context(), idleBefore, now, 1); n != 1 || err != nil {
		t.Fatalf("platform ExpireIdle = %d, %v", n, err)
	}
	if n, err := store.ExpireIdle(t.Context(), idleBefore, now, 10); n != 0 || err != nil {
		t.Fatalf("platform ExpireIdle again = %d, %v", n, err)
	}
	if n, err := store.PurgeEnded(t.Context(), retention, 10); n != 1 || err != nil {
		t.Fatalf("platform PurgeEnded = %d, %v", n, err)
	}
	if got := platform(); !slices.Equal(got, []string{"active:open", "ended-recent:signed_out", "idle:expired"}) {
		t.Fatalf("platform after the repository = %v", got)
	}
	for _, tenant := range w.Tenants {
		if got := State(t, tenant); !slices.Equal(got, all) {
			t.Fatalf("tenant %d changed by the platform realm: %v", tenant, got)
		}
	}

	// Repository, tenant realm: the first tenant only.
	w.InTenant(t, w.Tenants[0], func(ctx context.Context) {
		if n, err := store.ExpireIdle(ctx, idleBefore, now, 10); n != 1 || err != nil {
			t.Fatalf("tenant ExpireIdle = %d, %v", n, err)
		}
		if n, err := store.PurgeEnded(ctx, retention, 10); n != 1 || err != nil {
			t.Fatalf("tenant PurgeEnded = %d, %v", n, err)
		}
	})
	if got := State(t, w.Tenants[0]); !slices.Equal(got, []string{"active:open", "ended-recent:signed_out", "idle:expired"}) {
		t.Fatalf("first tenant after the repository = %v", got)
	}
	if got := State(t, w.Tenants[1]); !slices.Equal(got, all) {
		t.Fatalf("second tenant changed by the first tenant's realm: %v", got)
	}

	// Batches: five more idle platform entries, two per statement.
	for i := range 5 {
		if err := store.Start(t.Context(), contracts.AccountSession{ID: fmt.Sprintf("batch-%d", i), UserID: w.Platform, CreatedAt: now.Add(-5 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{2, 2, 1, 0} {
		if n, err := store.ExpireIdle(t.Context(), idleBefore, now, 2); n != want || err != nil {
			t.Fatalf("batch ExpireIdle = %d, %v; want %d", n, err, want)
		}
	}

	// The job: declared and scheduled on the platform; one run covers the
	// platform and every tenant, each inside its own scope.
	tasks, _ := module.Current().ScheduledTaskList()
	if !slices.ContainsFunc(tasks, func(task corecontracts.ScheduledTask) bool {
		return task.Key == providers.SessionPruneJob && task.Scope == corecontracts.SchedulePlatform && task.Enabled
	}) {
		t.Fatal("access.sessions_prune is not scheduled")
	}
	types, _ := module.Current().JobTypeList()
	index := slices.IndexFunc(types, func(d corecontracts.JobDefinition) bool { return d.Type == providers.SessionPruneJob })
	if index < 0 || types[index].Tenant {
		t.Fatal("access.sessions_prune is not a platform job")
	}
	// The second tenant's "active" entry is idle there only: the same ID
	// stays open in the first tenant and on the platform.
	w.InTenant(t, w.Tenants[1], func(ctx context.Context) {
		if _, err := store.End(ctx, w.Owners[1], "active", contracts.EndedRevoked, now); err != nil {
			t.Fatal(err)
		}
		if err := store.Start(ctx, contracts.AccountSession{ID: "stale", UserID: w.Owners[1], CreatedAt: now.Add(-48 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	})
	run := &jobRun{}
	if err := types[index].Handle(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if run.facts["expired"] != "2" || run.facts["purged"] != "1" || run.facts["skipped"] != "0" || run.facts["truncated"] != "false" {
		t.Fatalf("job facts = %v", run.facts)
	}
	if tenants := run.facts["tenants"]; tenants == "0" || tenants == "" {
		t.Fatalf("job tenants = %v", run.facts)
	}
	if got := State(t, w.Tenants[1]); !slices.Equal(got, []string{"active:revoked", "ended-recent:signed_out", "idle:expired", "stale:expired"}) {
		t.Fatalf("second tenant after the job = %v", got)
	}
	if got := State(t, w.Tenants[0]); !slices.Equal(got, []string{"active:open", "ended-recent:signed_out", "idle:expired"}) {
		t.Fatalf("first tenant after the job = %v", got)
	}
	if got := platform(); !slices.Contains(got, "active:open") || !slices.Contains(got, "batch-0:expired") || len(got) != 8 {
		t.Fatalf("platform after the job = %v", got)
	}

	// The Sessions tab never lists an expired browser, even before the next
	// run: an entry idle past the lifetime shows as expired in the history.
	if err := store.Start(t.Context(), contracts.AccountSession{ID: "forgotten", UserID: w.Platform, Device: "Firefox · Linux", CreatedAt: now.Add(-3 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	security := w.Browser.Page("/account").Props["security"].(map[string]any)
	for _, s := range security["sessions"].([]any) {
		if s.(map[string]any)["id"] == "forgotten" {
			t.Fatal("an expired session is listed as signed in")
		}
	}
	expired := false
	for _, s := range security["history"].([]any) {
		row := s.(map[string]any)
		expired = expired || (row["id"] == "forgotten" && row["ended"] == contracts.EndedExpired)
	}
	if !expired {
		t.Fatalf("history = %v", security["history"])
	}
	w.Browser.JSON("GET", "/api/me", nil, 200)
}
