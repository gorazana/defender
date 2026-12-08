package fixture

import (
	accessfixture "app/tests/packages/access/feature/fixture"
	"context"
	"errors"
	"fmt"
	"github.com/gorazana/core/contracts/tenancy"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/scope"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/testing/accounttest"
	"github.com/gorazana/defender/usecases"
)

type session struct {
	id     uint
	logins int
}

func (s *session) UserID(context.Context) (uint, error) {
	if s.id == 0 {
		return 0, contracts.ErrUserNotFound
	}
	return s.id, nil
}
func (s *session) Login(_ context.Context, id uint) error { s.id = id; s.logins++; return nil }
func (s *session) Logout(context.Context) error           { s.id = 0; return nil }

func Run(t *testing.T, dsn string) {
	cfg := facades.Config()
	dir := t.TempDir()
	const password = "Synthetic-sso-access-783!"
	for k, v := range map[string]any{"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(dir, "landlord.sqlite"), "session.default": "file", "session.files": filepath.Join(dir, "sessions"), "session.gc_interval": -1, "hashing.bcrypt.rounds": 4, "AUTH_SEED_EMAIL": "platform@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Platform", "TENANT_SHARED_CONNECTION": "sqlite", "TENANT_LOCK_DIRECTORY": filepath.Join(dir, "locks"), "TENANT_SQLITE_DATABASES": 0, "filesystems.disks.local.root": filepath.Join(dir, "disk"), "DOCUMENTATION_BACKGROUND": false} {
		old := cfg.Get(k)
		cfg.Add(k, v)
		t.Cleanup(func() { cfg.Add(k, old) })
	}
	if dsn != "" {
		parsed, e := url.Parse(dsn)
		if e != nil || parsed.Scheme != "postgres" || parsed.User == nil {
			t.Fatal("invalid disposable PostgreSQL URL")
		}
		password, _ := parsed.User.Password()
		port := parsed.Port()
		if port == "" {
			port = "5432"
		}
		ssl := parsed.Query().Get("sslmode")
		if ssl == "" {
			ssl = "disable"
		}
		for k, v := range map[string]any{"labels.product": "", "database.default": "postgres", "database.connections.postgres.host": parsed.Hostname(), "database.connections.postgres.port": port, "database.connections.postgres.database": strings.TrimPrefix(parsed.Path, "/"), "database.connections.postgres.username": parsed.User.Username(), "database.connections.postgres.password": password, "database.connections.postgres.sslmode": ssl, "TENANT_SHARED_CONNECTION": "postgres"} {
			old := cfg.Get(k)
			cfg.Add(k, v)
			t.Cleanup(func() { cfg.Add(k, old) })
		}
	}
	app := accessfixture.Boot(t)
	// accounttest reads the owners' invitation links from captured mail.
	accessfixture.InstallMail(app)
	for _, cmd := range []string{"migrate", "migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if e := app.MakeArtisan().Call(cmd); e != nil {
			t.Fatal(e)
		}
	}
	browser := accounttest.SignIn(t, app, "localhost", "platform@example.test", password)
	var operators []uint
	if e := facades.Orm().Query().Table("users").Where("email = ?", "platform@example.test").Pluck("id", &operators); e != nil || len(operators) != 1 {
		t.Fatal("platform operator", operators, e)
	}
	operator := operators[0]
	ops, e := facades.Resolve[tenancy.Tenants](tenancy.TenantsBinding)
	if e != nil {
		t.Fatal(e)
	}
	accounts, _ := facades.Resolve[coresecurity.Accounts](coresecurity.AccountsBinding)
	catalogue, _ := facades.Resolve[coresecurity.Catalogue](coresecurity.CatalogueBinding)
	passwords, _ := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	repo := repositories.ExternalIdentities{}
	policy := contracts.ExternalProviderPolicy{ProviderID: "idp", AllowedDomains: []string{"example.test"}}
	identity := contracts.VerifiedExternalIdentity{Subject: "subject", Email: "owner@example.test", Name: "Owner", EmailVerified: true}
	run := time.Now().UnixNano() % 1000000000
	for _, slug := range []string{fmt.Sprintf("ext-one-%d", run), fmt.Sprintf("ext-two-%d", run)} {
		tenant := featuretest.ID(browser.JSON("POST", "/api/admin/tenants", map[string]any{"name": slug, "slug": slug}, 201)["tenant"])
		host := slug + ".example.test"
		browser.JSON("POST", fmt.Sprintf("/api/admin/tenants/%d/domains", tenant), map[string]any{"host": host}, 204)
		if e := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); e != nil {
			t.Fatal(e)
		}
		// The owner is invited through security.Accounts and chooses the
		// password in Defender's own accept flow (ADR-23 R43, R59.4).
		accounttest.Owner(t, app, scope.TenantID(tenant), host, identity.Email, password)
		ctx, release, e := ops.Enter(t.Context(), scope.TenantID(tenant))
		if e != nil {
			t.Fatal(e)
		}
		ownerAccount, known, e := accounts.ByEmail(ctx, identity.Email)
		if e != nil || !known || !ownerAccount.Active {
			t.Fatal("owner account", ownerAccount, known, e)
		}
		owner := uint(ownerAccount.ID)
		if _, e := catalogue.Sync(ctx, "sso", []coresecurity.Permission{{Name: "sso.providers.manage", Label: "Manage SSO"}}); e != nil {
			t.Fatal(e)
		}
		users, roles, _, checker, e := repositories.NewMemberRepositories(ctx)
		if e != nil {
			t.Fatal(e)
		}
		roleRows, e := roles.List(ctx)
		if e != nil || len(roleRows) == 0 {
			t.Fatal(e)
		}
		if dsn != "" {
			policyCreationRace(t, ctx, owner)
		}
		sess := &session{id: owner}
		held := uint(0)
		login := usecases.NewLogin(users, passwords, sess)
		login.Policy = repo
		service := &usecases.External{Store: repo, Users: users, RolesStore: roles, Checker: checker, Session: sess, Login: login, Hold: func(_ context.Context, id uint) error { held = id; return nil }}
		for _, bad := range []contracts.VerifiedExternalIdentity{{Subject: "bad", Email: identity.Email}, {Subject: "bad", Email: "owner@other.test", EmailVerified: true}} {
			if _, e := service.SignIn(ctx, bad, policy); e == nil {
				t.Fatal("unverified/domain linked")
			}
		}
		result, e := service.SignIn(ctx, identity, policy)
		if e != nil || result.UserID != owner || !result.Linked {
			t.Fatal(result, e)
		}
		changed := identity
		changed.Email = "somebody@other.test"
		changed.EmailVerified = false
		result, e = service.SignIn(ctx, changed, policy)
		if e != nil || result.UserID != owner || result.Linked {
			t.Fatal("subject stability", result, e)
		}
		if links, e := repo.Links(ctx, owner); e != nil || len(links) != 1 {
			t.Fatal(links, e)
		}
		// SSO-FIX-03: once an account is linked to a provider, a different
		// subject of that provider with the same (verified) email is refused.
		recycled := identity
		recycled.Subject = "recycled"
		if _, e := service.SignIn(ctx, recycled, policy); !errors.Is(e, contracts.ErrExternalIdentity) {
			t.Fatal("second subject linked by email", e)
		}
		jit := policy
		jit.CreateAccounts = true
		basic := domain.Role{Name: "basic", DisplayName: "Member"}
		if e := roles.Create(ctx, &basic, nil); e != nil {
			t.Fatal(e)
		}
		jit.DefaultRoleID = basic.ID
		newIdentity := contracts.VerifiedExternalIdentity{Subject: "new", Email: "new@example.test", Name: "New member", EmailVerified: true}
		created, e := service.SignIn(ctx, newIdentity, jit)
		if e != nil || !created.Created {
			t.Fatal(created, e)
		}
		member, e := users.FindByID(ctx, created.UserID)
		if e != nil || len(member.Roles) != 1 || member.Roles[0].ID != jit.DefaultRoleID {
			t.Fatal(member, e)
		}
		// SEC-018: verified IdP claims are still untrusted display text.
		// Exercise the real JIT persistence boundary in each tenant/database.
		for _, tc := range []struct {
			key, name, want string
		}{
			{"controls", " \u202eRenée\u2066\x00  \tMartin\u2069\u202c\r\n ", "Renée Martin"},
			{"format-only", "\u202e\u2066\x00\u2069\u202c", "jit-format-only@example.test"},
			{"whitespace", " \r\n\t ", "jit-whitespace@example.test"},
			{"ordinary", "Élodie O'Connor", "Élodie O'Connor"},
		} {
			claim := contracts.VerifiedExternalIdentity{
				Subject: "jit-" + tc.key, Email: "jit-" + tc.key + "@example.test",
				Name: tc.name, EmailVerified: true,
			}
			result, err := service.SignIn(ctx, claim, jit)
			if err != nil || !result.Created || !result.Linked {
				t.Fatalf("JIT %s: result=%+v err=%v", tc.key, result, err)
			}
			stored, err := users.FindByID(ctx, result.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Name != tc.want {
				t.Fatalf("JIT %s stored name = %q, want %q", tc.key, stored.Name, tc.want)
			}
			// A later sign-in must not overwrite the account's chosen name.
			claim.Name = "\u202eReplacement"
			repeated, err := service.SignIn(ctx, claim, jit)
			if err != nil || repeated.UserID != result.UserID || repeated.Created || repeated.Linked {
				t.Fatalf("JIT %s repeat: result=%+v err=%v", tc.key, repeated, err)
			}
			stored, err = users.FindByID(ctx, result.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Name != tc.want {
				t.Fatalf("JIT %s name changed on repeat: %q", tc.key, stored.Name)
			}
		}
		// A JIT administrator has no usable password recovery route yet.
		empty := &domain.User{Name: "Unset password", Email: "unset@example.test", Status: domain.StatusActive}
		if e := users.CreateWithAccess(ctx, empty, contracts.UserAccess{RoleIDs: []uint{roleRows[0].ID}}); e != nil {
			t.Fatal(e)
		}
		emptyPolicy := contracts.SSOPolicy{Required: true, BreakGlassUserID: empty.ID}
		if e := service.ConfigurePolicy(ctx, emptyPolicy, 1); e == nil {
			t.Fatal("unset credential configured")
		}
		if e := repo.SavePolicy(ctx, emptyPolicy); e == nil {
			t.Fatal("unset credential transaction accepted")
		}
		adminJIT := jit
		adminJIT.DefaultRoleID = roleRows[0].ID
		adminIdentity := contracts.VerifiedExternalIdentity{Subject: "jit-admin", Email: "jit-admin@example.test", EmailVerified: true}
		adminCreated, e := service.SignIn(ctx, adminIdentity, adminJIT)
		if e != nil {
			t.Fatal(e)
		}
		sess.id = owner
		choices, e := service.BreakGlassAccounts(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, choice := range choices {
			if choice.ID == adminCreated.UserID || choice.ID == empty.ID {
				t.Fatal("passwordless JIT offered for recovery")
			}
		}
		candidate := contracts.SSOPolicy{Required: true, BreakGlassUserID: adminCreated.UserID}
		if e := service.ConfigurePolicy(ctx, candidate, 1); e == nil {
			t.Fatal("passwordless recovery configured")
		}
		if e := repo.SavePolicy(ctx, candidate); e == nil {
			t.Fatal("transaction accepted passwordless recovery")
		}
		// Redeem an actual native password-reset token; no mail delivery is needed
		// to exercise the supported credential-write and session-revocation path.
		resetStore := repositories.AccountStore{}
		resetAt := time.Now().UTC()
		resetSecret := fmt.Sprintf("synthetic-reset-%d", adminCreated.UserID)
		if _, e := resetStore.Issue(ctx, contracts.AccountToken{ID: fmt.Sprintf("reset-%d", adminCreated.UserID), UserID: adminCreated.UserID, Purpose: contracts.TokenReset, Email: adminIdentity.Email, Hash: usecases.HashToken(resetSecret), CreatedAt: resetAt, ExpiresAt: resetAt.Add(time.Hour)}, time.Time{}, 0); e != nil {
			t.Fatal(e)
		}
		recovery := usecases.Recovery{Users: users, Passwords: passwords, Tokens: resetStore}
		if _, e := recovery.Reset(ctx, resetSecret, password); e != nil {
			t.Fatal(e)
		}

		choices, e = service.BreakGlassAccounts(ctx)
		if e != nil {
			t.Fatal(e)
		}
		found := false
		for _, choice := range choices {
			found = found || choice.ID == adminCreated.UserID
		}
		if !found {
			t.Fatal("password setup did not enable recovery eligibility")
		}
		if e := service.ConfigurePolicy(ctx, candidate, 1); e != nil {
			t.Fatal(e)
		}
		if e := service.ConfigurePolicy(ctx, contracts.SSOPolicy{}, 0); e != nil {
			t.Fatal(e)
		}
		// The bootstrap uses this existing DB-backed purpose, with one winner even
		// across independent adapter instances and without a shared cache service.
		nonce := fmt.Sprintf("bootstrap-%d", adminCreated.UserID)
		token := contracts.AccountToken{ID: nonce, UserID: adminCreated.UserID, Purpose: "sso_enrol", Hash: usecases.HashToken(nonce), CreatedAt: resetAt, ExpiresAt: resetAt.Add(5 * time.Minute)}
		if _, e := resetStore.Issue(ctx, token, time.Time{}, 0); e != nil {
			t.Fatal(e)
		}
		if _, e := resetStore.Find(t.Context(), "sso_enrol", token.Hash, resetAt); !errors.Is(e, contracts.ErrTokenInvalid) {
			t.Fatal("cross-realm bootstrap token", e)
		}
		if _, e := resetStore.Find(ctx, "sso_enrol", token.Hash, token.ExpiresAt); !errors.Is(e, contracts.ErrTokenInvalid) {
			t.Fatal("expired bootstrap token", e)
		}
		var winners atomic.Int32
		var attempts sync.WaitGroup
		for range 8 {
			attempts.Add(1)
			go func() {
				defer attempts.Done()
				used, e := (repositories.AccountStore{}).Use(ctx, token.ID, resetAt)
				if e == nil && used {
					winners.Add(1)
				}
			}()
		}
		attempts.Wait()
		if winners.Load() != 1 {
			t.Fatal("bootstrap token winners", winners.Load())
		}
		if used, e := resetStore.Use(ctx, token.ID, resetAt); e != nil || used {
			t.Fatal("bootstrap token replay", used, e)
		}
		// Competing initial confirmations may establish exactly one factor. A
		// stale completion must not change that secret or its recovery-code set.
		var enrollmentWinners atomic.Int32
		var enrollmentAttempts sync.WaitGroup
		for i := range 8 {
			enrollmentAttempts.Add(1)
			go func(i int) {
				defer enrollmentAttempts.Done()
				if e := resetStore.EnableTwoFactor(ctx, empty.ID, fmt.Sprintf("secret-%d", i), int64(i+1), []string{fmt.Sprintf("recovery-%d", i)}, resetAt); e == nil {
					enrollmentWinners.Add(1)
				}
			}(i)
		}
		enrollmentAttempts.Wait()
		if enrollmentWinners.Load() != 1 {
			t.Fatal("initial MFA winners", enrollmentWinners.Load())
		}
		winningFactor, e := resetStore.TwoFactor(ctx, empty.ID)
		if e != nil {
			t.Fatal(e)
		}
		if e := resetStore.EnableTwoFactor(ctx, empty.ID, "stale-secret", 99, []string{"stale-recovery"}, resetAt); !errors.Is(e, contracts.ErrTwoFactorEnabled) {
			t.Fatal("stale MFA completion did not return typed conflict", e)
		}
		unchanged, e := resetStore.TwoFactor(ctx, empty.ID)
		if e != nil || unchanged.Secret != winningFactor.Secret || unchanged.LastStep != winningFactor.LastStep {
			t.Fatal("winning factor replaced", e)
		}
		if used, e := resetStore.UseRecoveryCode(ctx, empty.ID, "stale-recovery", resetAt); e != nil || used {
			t.Fatal("stale recovery code installed", e)
		}
		winnerCode := strings.Replace(winningFactor.Secret, "secret-", "recovery-", 1)
		if used, e := resetStore.UseRecoveryCode(ctx, empty.ID, winnerCode, resetAt); e != nil || !used {
			t.Fatal("winning recovery code replaced", e)
		}
		// A role missing from this realm cannot create an account or leave a link.
		invalid := jit
		invalid.DefaultRoleID = 1
		bad := newIdentity
		bad.Subject = "missing-role"
		bad.Email = "missing@example.test"
		if _, e := service.SignIn(ctx, bad, invalid); e == nil {
			t.Fatal("missing role created")
		}
		if exists, e := users.EmailExists(ctx, bad.Email); e != nil || exists {
			t.Fatal("partial JIT", exists, e)
		}
		// Parallel deliveries may fail transiently, but can never create duplicates.
		var wg sync.WaitGroup
		concurrent := newIdentity
		concurrent.Subject = "parallel"
		concurrent.Email = "parallel@example.test"
		for range 5 {
			wg.Add(1)
			go func() { defer wg.Done(); _, _ = repo.Resolve(ctx, concurrent, jit, true) }()
		}
		wg.Wait()
		stable, e := repo.Resolve(ctx, concurrent, jit, true)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := users.Search(ctx, contracts.UserQuery{Search: concurrent.Email, Page: 1, PerPage: 10})
		if e != nil || rows.Total != 1 || rows.Users[0].ID != stable.UserID {
			t.Fatal("duplicate JIT", rows, e)
		}
		// MFA never creates the final session until the existing second step succeeds.
		db, e := coredatabase.Scoped(ctx)
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now().UTC()
		if _, e = db.Query().Model(&entities.MemberUser{}).Where("id = ?", owner).Update("mfa_enabled_at", now); e != nil {
			t.Fatal(e)
		}
		before := sess.logins
		result, e = service.SignIn(ctx, identity, policy)
		if e != nil || !result.PendingMFA || held != owner || sess.logins != before {
			t.Fatal("MFA bypass", result, e)
		}
		if _, e = db.Query().Model(&entities.MemberUser{}).Where("id = ?", owner).Update("mfa_enabled_at", nil); e != nil {
			t.Fatal(e)
		}
		sess.id = owner
		if e = service.ConfigurePolicy(ctx, contracts.SSOPolicy{Required: true, BreakGlassUserID: owner}, 0); e == nil {
			t.Fatal("enabled without provider")
		}
		if e = service.ConfigurePolicy(ctx, contracts.SSOPolicy{Required: true, BreakGlassUserID: owner}, 1); e != nil {
			t.Fatal(e)
		}
		if e = service.CheckProviderDisable(ctx, 0); !errors.Is(e, contracts.ErrSSORequired) {
			t.Fatal(e)
		}
		if e = users.SetStatus(ctx, []uint{owner}, domain.StatusInactive, owner); e == nil {
			t.Fatal("break-glass deactivated")
		}
		if e = users.Delete(ctx, owner); e == nil {
			t.Fatal("break-glass deleted")
		}
		if e = roles.Delete(ctx, roleRows[0].ID); e == nil {
			t.Fatal("break-glass role deleted")
		}
		if choices, e := service.BreakGlassAccounts(ctx); e != nil || len(choices) == 0 {
			t.Fatal("break-glass choices", choices, e)
		}
		if choices, e := service.Roles(ctx); e != nil || len(choices) == 0 {
			t.Fatal("role choices", choices, e)
		}
		// Correct passwords cannot bypass SSO; break-glass retains normal login.
		hash, e := passwords.Make(password)
		if e != nil {
			t.Fatal(e)
		}
		if e = users.UpdatePassword(ctx, member.ID, hash, owner, false); e != nil {
			t.Fatal(e)
		}
		if _, e = login.Execute(ctx, usecases.LoginInput{Email: member.Email, Password: password}); !errors.Is(e, usecases.ErrInvalidCredentials) {
			t.Fatal("password bypass", e)
		}
		if _, e = login.Execute(ctx, usecases.LoginInput{Email: identity.Email, Password: password}); e != nil {
			t.Fatal("break glass blocked", e)
		}
		// A support session acts as a Support actor (ADR-23 R59.7.2); the
		// held session still names the owner, so only the kind refuses.
		support := scope.WithActor(ctx, scope.Actor{Kind: scope.Support, ID: scope.ActorID(operator)})
		if e = service.Unlink(support, "idp", "subject"); e == nil {
			t.Fatal("support mutation")
		}
		if _, e = service.SignIn(support, identity, policy); e == nil {
			t.Fatal("support SSO")
		}
		sess.id = member.ID
		if _, e := service.Links(ctx, owner); e == nil {
			t.Fatal("unauthorized linked identity read")
		}
		if links, e := service.Links(ctx, 0); e != nil || len(links) != 1 {
			t.Fatal("self links", links, e)
		}
		if e := service.ConfigurePolicy(ctx, contracts.SSOPolicy{}, 0); e == nil {
			t.Fatal("ordinary account changed SSO policy")
		}
		if e = service.Unlink(ctx, "idp", "subject"); e == nil {
			t.Fatal("unlinked another user")
		}
		if e = service.Unlink(ctx, "idp", "new"); !errors.Is(e, contracts.ErrSSORequired) {
			t.Fatal("last link removed", e)
		}
		if e = users.SetStatus(ctx, []uint{member.ID}, domain.StatusInactive, owner); e != nil {
			t.Fatal(e)
		}
		if _, e = service.SignIn(ctx, newIdentity, jit); e == nil {
			t.Fatal("inactive linked account signed in")
		}
		sess.id = owner
		if e = service.ConfigurePolicy(ctx, contracts.SSOPolicy{}, 0); e != nil {
			t.Fatal(e)
		}
		sess.id = member.ID
		if e = service.Unlink(ctx, "idp", "new"); e != nil {
			t.Fatal(e)
		}
		release()
	}
	// No tenant identity falls through to platform. Platform JIT is prohibited.
	if _, e := repo.Resolve(t.Context(), identity, policy, true); e == nil {
		t.Fatal("tenant account found on landlord")
	}
	platform := identity
	platform.Email = "platform@example.test"
	if _, e := repo.Resolve(t.Context(), platform, contracts.ExternalProviderPolicy{ProviderID: "idp", CreateAccounts: true, DefaultRoleID: 1}, true); e == nil {
		t.Fatal("platform JIT")
	}
	linked, e := repo.Resolve(t.Context(), platform, policy, true)
	if e != nil || !linked.Linked {
		t.Fatal(linked, e)
	}
	recycledPlatform := platform
	recycledPlatform.Subject = "recycled"
	if _, e := repo.Resolve(t.Context(), recycledPlatform, policy, true); !errors.Is(e, contracts.ErrExternalIdentity) {
		t.Fatal("platform second subject linked by email", e)
	}
	browser.JSON("GET", "/api/account/external-identities", nil, 200)
	browser.JSON("DELETE", "/api/account/external-identities", map[string]any{"provider_id": "idp", "subject": "subject"}, 204)
	if links, e := repo.Links(t.Context(), linked.UserID); e != nil || len(links) != 0 {
		t.Fatal(links, e)
	}
}
