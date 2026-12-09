// Package fixture runs the A2 recovery issue-limit scenario on SQLite or,
// given a disposable PostgreSQL URL, on PostgreSQL.
package fixture

import (
	"context"
	coredatabase "github.com/gorazana/core/database"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"app/tests/packages/access/feature/sessions/pruning/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/usecases"
)

// Burst is the number of simultaneous reset requests for one person.
const Burst = 16

// barrier holds every Issue call until the whole burst has arrived, so all
// of them check the limit at the same moment.
type barrier struct {
	contracts.AccountTokens
	arrived atomic.Int32
	ready   chan struct{}
	once    sync.Once
}

func newBarrier() *barrier {
	return &barrier{AccountTokens: repositories.AccountStore{}, ready: make(chan struct{})}
}

func (b *barrier) Issue(ctx context.Context, token contracts.AccountToken, since time.Time, limit int) (bool, error) {
	if b.arrived.Add(1) == Burst {
		b.once.Do(func() { close(b.ready) })
	}
	select {
	case <-b.ready:
	case <-time.After(5 * time.Second):
	}
	return b.AccountTokens.Issue(ctx, token, since, limit)
}

// mailSpy counts the links sent.
type mailSpy struct {
	mu   sync.Mutex
	sent map[string]int
}

func (m *mailSpy) Send(_ context.Context, to, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent[to]++
	return nil
}

// links resolves synthetic link addresses; mail is delivered.
type links struct{}

func (links) Base(context.Context, string) (string, error) {
	return "https://synthetic.example.test/reset-password/", nil
}
func (links) Mail(_ context.Context, _, link string) (string, string) {
	return "Reset", "synthetic link " + link
}
func (links) Ready(context.Context) bool { return true }

// burst sends Burst simultaneous reset requests for email in ctx's realm and
// returns the number of reset tokens stored and links sent for the person.
func burst(t *testing.T, ctx context.Context, users contracts.UserRepository, email string) (int64, int) {
	t.Helper()
	spy := &mailSpy{sent: map[string]int{}}
	var sends sync.WaitGroup
	recovery := &usecases.Recovery{Users: users, Tokens: newBarrier(), Mail: spy, Links: links{}, Sent: func(error) { sends.Done() }}
	sends.Add(Burst) // released below for requests that sent nothing
	var requests sync.WaitGroup
	for range Burst {
		requests.Add(1)
		go func() {
			defer requests.Done()
			if err := recovery.RequestReset(ctx, email); err != nil {
				t.Errorf("reset request: %v", err)
			}
		}()
	}
	requests.Wait()
	user, err := users.FindByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	stored := resetTokens(t, ctx, user.ID)
	for range Burst - int(stored) {
		sends.Done()
	}
	waited := make(chan struct{})
	go func() { sends.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("the links were not sent")
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	return stored, spy.sent[email]
}

// resetTokens counts the person's reset tokens in ctx's realm.
func resetTokens(t *testing.T, ctx context.Context, userID uint) int64 {
	t.Helper()
	where := "user_id = ? AND purpose = ?"
	var (
		n   int64
		err error
	)
	if scope.From(ctx).Tenant != 0 {
		db, e := coredatabase.Scoped(ctx)
		if e != nil {
			t.Fatal(e)
		}
		n, err = db.Table("member_account_tokens").Where(where, userID, contracts.TokenReset).Count()
	} else {
		n, err = facades.Orm().WithContext(ctx).Query().Table("account_tokens").Where(where, userID, contracts.TokenReset).Count()
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Run checks the per-person issue limit under a simultaneous burst in the
// platform realm and in two tenants.
func Run(t *testing.T, dsn string) {
	fixture.Configure(t, dsn)
	w := fixture.Boot(t)
	if stored, sent := burst(t, t.Context(), repositories.NewUsers(), "platform@example.test"); stored != usecases.IssueLimit || sent != usecases.IssueLimit {
		t.Fatalf("platform: %d tokens stored and %d links sent for %d simultaneous requests, want %d", stored, sent, Burst, usecases.IssueLimit)
	}
	w.InTenant(t, w.Tenants[0], func(ctx context.Context) {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stored, sent := burst(t, ctx, users, "owner@example.test"); stored != usecases.IssueLimit || sent != usecases.IssueLimit {
			t.Fatalf("tenant: %d tokens stored and %d links sent, want %d", stored, sent, usecases.IssueLimit)
		}
	})
	// The same address in another tenant has its own limit.
	w.InTenant(t, w.Tenants[1], func(ctx context.Context) {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stored, sent := burst(t, ctx, users, "owner@example.test"); stored != usecases.IssueLimit || sent != usecases.IssueLimit {
			t.Fatalf("second tenant: %d tokens stored and %d links sent, want %d", stored, sent, usecases.IssueLimit)
		}
	})
}
