package security

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/security/contracttest"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/kernel/subject"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/internal/storetest"
	"github.com/gorazana/defender/usecases"
)

// The core contract suites (ADR-23 R39, R59.2) run against Defender's four
// ports on real SQL: the installation tables for tenant 0 and the member
// tables for tenants, all on one test store.

var nextAccount atomic.Uint64

func init() { nextAccount.Store(1000) }

// newAccount inserts an active account in tenant's realm with password hash
// "hash" and returns its id.
func newAccount(t *testing.T, s *storetest.Store, tenant scope.TenantID) uint {
	t.Helper()
	id := uint(nextAccount.Add(1))
	now := time.Now().UTC()
	email := "account" + strconv.FormatUint(uint64(id), 10) + "@example.test"
	if tenant == 0 {
		s.Exec(t, `INSERT INTO users(id,name,email,password,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, id, "Account", email, "hash", "active", now, now)
	} else {
		s.Exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, tenant, id, "Account", email, "hash", "active", now, now)
	}
	return id
}

func realmTable(tenant scope.TenantID, table string) (string, string) {
	if tenant == 0 {
		return table, "1 = 1"
	}
	return "member_" + table, "tenant_id = " + strconv.FormatUint(uint64(tenant), 10)
}

// request is a security.Request carrying session values.
type request map[string]string

func (request) Host() string              { return "" }
func (request) Header(string) string      { return "" }
func (request) Cookie(string) string      { return "" }
func (r request) Session(k string) string { return r[k] }

type identityFixture struct {
	t     *testing.T
	store *storetest.Store
	ids   map[*request]uint
}

func (f *identityFixture) Identity() coresecurity.Identity { return Identity{} }

func (f *identityFixture) SignIn(t *testing.T, tenant scope.TenantID) coresecurity.Request {
	return signedIn(t, f.store, tenant, newAccount(t, f.store, tenant))
}

// signedIn returns a request carrying a valid guard session for account id
// of tenant's realm.
func signedIn(t *testing.T, s *storetest.Store, tenant scope.TenantID, id uint) request {
	t.Helper()
	guard := guardOf(scope.WithTenant(context.Background(), tenant))
	stamp, err := credentialStamp(guard, id, "hash")
	if err != nil {
		t.Fatal(err)
	}
	device := "device" + strconv.FormatUint(uint64(tenant), 10) + "-" + strconv.FormatUint(uint64(id), 10)
	sessions, _ := realmTable(tenant, "account_sessions")
	if tenant == 0 {
		s.Exec(t, `INSERT INTO `+sessions+`(id,user_id,device,address,created_at,last_seen_at) VALUES(?,?,?,?,?,?)`, device, id, "", "", 0, 0)
	} else {
		s.Exec(t, `INSERT INTO `+sessions+`(tenant_id,id,user_id,device,address,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)`, tenant, device, id, "", "", 0, 0)
	}
	return request{"auth_" + guard + "_id": strconv.FormatUint(uint64(id), 10), credentialKey(guard): stamp, deviceKey(guard): device}
}

func (f *identityFixture) Deactivate(t *testing.T, tenant scope.TenantID, req coresecurity.Request) {
	guard := guardOf(scope.WithTenant(context.Background(), tenant))
	users, where := realmTable(tenant, "users")
	f.store.Exec(t, `UPDATE `+users+` SET status = 'inactive' WHERE `+where+` AND id = ?`, req.Session("auth_"+guard+"_id"))
}

func (f *identityFixture) Fail(*testing.T) { f.store.Fail() }

func TestIdentityContract(t *testing.T) {
	contracttest.Identity(t, func(t *testing.T) contracttest.IdentityFixture {
		return &identityFixture{t: t, store: storetest.Open(t, nil)}
	})
}

type permissionsFixture struct{ store *storetest.Store }

func (f *permissionsFixture) Permissions() coresecurity.Permissions { return Permissions{} }

func (f *permissionsFixture) Account(t *testing.T, tenant scope.TenantID) scope.Actor {
	return scope.Actor{ID: scope.ActorID(newAccount(t, f.store, tenant)), Kind: scope.User}
}

// grantDirect syncs permission to tenant's catalogue and grants it directly.
func grantDirect(t *testing.T, s *storetest.Store, tenant scope.TenantID, user uint, permission string) {
	t.Helper()
	ctx := scope.WithTenant(context.Background(), tenant)
	if _, err := (repositories.Catalogue{}).Sync(ctx, "contracttest", []coresecurity.Permission{{Name: permission, Label: permission, Available: coresecurity.Everywhere}}); err != nil {
		t.Fatal(err)
	}
	permissions, where := realmTable(tenant, "permissions")
	var id uint
	if err := s.DB.Raw(`SELECT id FROM `+permissions+` WHERE `+where+` AND name = ?`, permission).Scan(&id).Error; err != nil || id == 0 {
		t.Fatalf("permission %s: %d, %v", permission, id, err)
	}
	if tenant == 0 {
		s.Exec(t, `INSERT INTO permission_user(permission_id,user_id) VALUES(?,?)`, id, user)
	} else {
		s.Exec(t, `INSERT INTO member_permission_user(tenant_id,permission_id,user_id) VALUES(?,?,?)`, tenant, id, user)
	}
}

func (f *permissionsFixture) Grant(t *testing.T, tenant scope.TenantID, actor scope.Actor, permission string) {
	grantDirect(t, f.store, tenant, uint(actor.ID), permission)
}

func (f *permissionsFixture) Record(_ *testing.T, tenant scope.TenantID, _ string) subject.Ref {
	return subject.Ref{Module: "contracttest", Type: "record", ID: "1", Tenant: tenant}
}

// Defender grants on the whole tenant only (ADR-23 R44).
func (f *permissionsFixture) UnitGrants() bool { return false }
func (f *permissionsFixture) GrantUnit(t *testing.T, _ scope.TenantID, _ scope.Actor, _, _ string) {
	t.Fatal("Defender has no unit grants")
}
func (f *permissionsFixture) Units(t *testing.T) contracttest.Units {
	t.Fatal("Defender has no unit grants")
	return contracttest.Units{}
}

// Deactivate makes actor's account inactive; its grants stay stored.
func (f *permissionsFixture) Deactivate(t *testing.T, tenant scope.TenantID, actor scope.Actor) {
	users, where := realmTable(tenant, "users")
	f.store.Exec(t, `UPDATE `+users+` SET status = 'inactive' WHERE `+where+` AND id = ?`, uint(actor.ID))
}

func TestPermissionsContract(t *testing.T) {
	contracttest.Permissions(t, func(t *testing.T) contracttest.PermissionsFixture {
		return &permissionsFixture{store: storetest.Open(t, nil)}
	})
}

type catalogueFixture struct{ store *storetest.Store }

func (f *catalogueFixture) Catalogue() coresecurity.Catalogue { return repositories.Catalogue{} }

func (f *catalogueFixture) Grant(t *testing.T, tenant scope.TenantID, permission string) {
	permissions, where := realmTable(tenant, "permissions")
	var id uint
	if err := f.store.DB.Raw(`SELECT id FROM `+permissions+` WHERE `+where+` AND name = ?`, permission).Scan(&id).Error; err != nil || id == 0 {
		t.Fatalf("permission %s: %d, %v", permission, id, err)
	}
	role := uint(nextAccount.Add(1))
	if tenant == 0 {
		f.store.Exec(t, `INSERT INTO roles(id,name,display_name) VALUES(?,?,?)`, role, "role"+strconv.Itoa(int(role)), "Role")
		f.store.Exec(t, `INSERT INTO permission_role(permission_id,role_id) VALUES(?,?)`, id, role)
		return
	}
	f.store.Exec(t, `INSERT INTO member_roles(tenant_id,id,name,display_name) VALUES(?,?,?,?)`, tenant, role, "role"+strconv.Itoa(int(role)), "Role")
	f.store.Exec(t, `INSERT INTO member_permission_role(tenant_id,permission_id,role_id) VALUES(?,?,?)`, tenant, id, role)
}

func (f *catalogueFixture) Names(t *testing.T, tenant scope.TenantID) map[string]string {
	permissions, where := realmTable(tenant, "permissions")
	var rows []struct{ Name, Description string }
	if err := f.store.DB.Raw(`SELECT name, description FROM ` + permissions + ` WHERE ` + where).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, row := range rows {
		out[row.Name] = row.Description
	}
	return out
}

func (f *catalogueFixture) Grants(t *testing.T, tenant scope.TenantID, permission string) int64 {
	permissions, where := realmTable(tenant, "permissions")
	var total int64
	for _, grants := range []string{"permission_role", "permission_user"} {
		table, _ := realmTable(tenant, grants)
		var n int64
		if err := f.store.DB.Raw(`SELECT COUNT(*) FROM `+table+` WHERE permission_id IN (SELECT id FROM `+permissions+` WHERE `+where+` AND name = ?)`, permission).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		total += n
	}
	return total
}

func (f *catalogueFixture) Foreign(t *testing.T, tenant scope.TenantID, name, owner string) {
	if tenant == 0 {
		f.store.Exec(t, `INSERT INTO permissions(name,module,description) VALUES(?,?,?)`, name, owner, name)
		return
	}
	f.store.Exec(t, `INSERT INTO member_permissions(tenant_id,id,name,module,description) VALUES(?,?,?,?,?)`, tenant, nextAccount.Add(1), name, owner, name)
}

func (f *catalogueFixture) Writes(*testing.T) int { return f.store.Writes() }

func TestCatalogueContract(t *testing.T) {
	contracttest.Catalogue(t, func(t *testing.T) contracttest.CatalogueFixture {
		return &catalogueFixture{store: storetest.Open(t, nil)}
	})
}

// hasher stands in for the password hasher (no bcrypt cost in tests).
type hasher struct{}

func (hasher) Make(value string) (string, error) { return "hashed:" + value, nil }
func (hasher) Check(value, hash string) bool     { return hash == "hashed:"+value }
func (hasher) NeedsRehash(string) bool           { return false }

// mailbox keeps the invitation emails (address and body).
type mailbox struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct{ to, body string }

func (m *mailbox) Send(_ context.Context, to, _, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to: to, body: body})
	return nil
}

// link waits for the latest invitation mailed to email and returns its token.
func (m *mailbox) link(t *testing.T, email string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		for i := len(m.sent) - 1; i >= 0; i-- {
			if m.sent[i].to == email {
				body := m.sent[i].body
				m.mu.Unlock()
				_, token, ok := strings.Cut(body, "/invitation/")
				if !ok || token == "" {
					t.Fatalf("invitation mail without a link: %q", body)
				}
				return strings.TrimSpace(token)
			}
		}
		m.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no invitation mailed to %s", email)
	return ""
}

type accountsFixture struct {
	store   *storetest.Store
	invites bool
	mail    *mailbox
}

func (f *accountsFixture) Accounts() coresecurity.Accounts {
	return Accounts{Passwords: hasher{}, Mail: f.mail,
		Ready: func(context.Context) bool { return f.invites },
		Compose: func(context.Context) (usecases.Compose, error) {
			return func(token string) (string, string) { return "Invitation", "/invitation/" + token }, nil
		}}
}

// Permissions is Defender's port unchanged: an invited account holds
// nothing until Accept (ADR-23 R59.7.1).
func (f *accountsFixture) Permissions() coresecurity.Permissions { return Permissions{} }

func (f *accountsFixture) Catalogue() coresecurity.Catalogue { return repositories.Catalogue{} }
func (f *accountsFixture) Invites() bool                     { return f.invites }

// Accept drives Defender's own accept use case with the token from the
// captured invitation mail; it never sets the status column directly.
func (f *accountsFixture) Accept(t *testing.T, tenant scope.TenantID, id scope.ActorID) {
	t.Helper()
	ctx := scope.WithTenant(context.Background(), tenant)
	found, err := f.Accounts().Find(ctx, id)
	if err != nil || found[id].Email == "" {
		t.Fatalf("invited account %d: %+v, %v", id, found, err)
	}
	token := f.mail.link(t, found[id].Email)
	var users contracts.UserRepository = repositories.NewUsers()
	if tenant != 0 {
		member, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		users = member
	}
	recovery := &usecases.Recovery{Users: users, Passwords: hasher{}, Tokens: repositories.AccountStore{}, Mail: f.mail}
	if _, err := recovery.Accept(ctx, token, "correct horse battery staple"); err != nil {
		t.Fatalf("accept %d: %v", id, err)
	}
}

func TestAccountsContract(t *testing.T) {
	for _, invites := range []bool{true, false} {
		t.Run("invites="+strconv.FormatBool(invites), func(t *testing.T) {
			contracttest.Accounts(t, func(t *testing.T) contracttest.AccountsFixture {
				return &accountsFixture{store: storetest.Open(t, nil), invites: invites, mail: &mailbox{}}
			})
		})
	}
}
