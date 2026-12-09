package security

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/security/contracttest"
	"github.com/gorazana/core/kernel/errs"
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
	return signedInWith(t, s, tenant, id, "hash")
}

// signedInWith is signedIn for an account whose password hash is hash.
func signedInWith(t *testing.T, s *storetest.Store, tenant scope.TenantID, id uint, hash string) request {
	t.Helper()
	guard := guardOf(scope.WithTenant(context.Background(), tenant))
	stamp, err := credentialStamp(guard, id, hash)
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

type catalogueFixture struct {
	store    *storetest.Store
	declared map[string]bool
}

func (f *catalogueFixture) Catalogue() coresecurity.Catalogue {
	return repositories.Catalogue{Declared: func(context.Context) (map[string]bool, error) { return f.declared, nil }}
}

// Declare makes names declared by an installed module (ADR-23 R63.2).
func (f *catalogueFixture) Declare(_ *testing.T, names ...string) {
	for _, name := range names {
		f.declared[name] = true
	}
}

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
		return &catalogueFixture{store: storetest.Open(t, nil), declared: map[string]bool{}}
	})
}

// hasher stands in for the password hasher (no bcrypt cost in tests).
type hasher struct{}

func (hasher) Make(value string) (string, error) { return "hashed:" + value, nil }
func (hasher) Check(value, hash string) bool     { return hash == "hashed:"+value }
func (hasher) NeedsRehash(string) bool           { return false }

// mailbox keeps the link emails (address and body).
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

func (m *mailbox) bodies() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out strings.Builder
	for _, mail := range m.sent {
		out.WriteString(mail.body + "\n")
	}
	return out.String()
}

type accountsFixture struct {
	store *storetest.Store
	mail  *mailbox
	// mailing is MailReady: it decides only whether links are mailed.
	mailing bool
}

func (f *accountsFixture) Accounts() coresecurity.Accounts {
	return Accounts{Passwords: hasher{}, Mail: f.mail,
		Ready: func(context.Context) bool { return f.mailing },
		Base: func(ctx context.Context, purpose string) (string, error) {
			path := "/reset-password/"
			if purpose == contracts.TokenInvite {
				path = "/invitation/"
			}
			return "https://realm-" + strconv.FormatUint(uint64(scope.From(ctx).Tenant), 10) + ".example.test" + path, nil
		}}
}

// Permissions is Defender's port unchanged: an invited account holds
// nothing until it accepts (ADR-23 R59.7.1).
func (f *accountsFixture) Permissions() coresecurity.Permissions { return Permissions{} }

func (f *accountsFixture) Catalogue() coresecurity.Catalogue { return repositories.Catalogue{} }

// Defender can always hold invited accounts: MailReady never makes an
// invitation unsupported (ADR-23 R62.2).
func (f *accountsFixture) Invites() bool { return true }

// recovery is Defender's own accept and reset use case on tenant's tables.
func (f *accountsFixture) recovery(t *testing.T, ctx context.Context) *usecases.Recovery {
	t.Helper()
	var users contracts.UserRepository = repositories.NewUsers()
	if scope.From(ctx).Tenant != 0 {
		member, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		users = member
	}
	return &usecases.Recovery{Users: users, Passwords: hasher{}, Tokens: repositories.AccountStore{}, Mail: f.mail}
}

// Redeem drives Defender's own accept (/invitation/{token}) or reset
// (/reset-password/{token}) use case with the link's secret, in tenant's
// realm; it never sets the status column directly. A refused link
// (contracts.ErrTokenInvalid) is errs.NotFound; any other failure fails t
// (ADR-23 R64.2).
func (f *accountsFixture) Redeem(t *testing.T, tenant scope.TenantID, link coresecurity.Link, password string) error {
	t.Helper()
	ctx := scope.WithTenant(context.Background(), tenant)
	token := link.URL[strings.LastIndex(link.URL, "/")+1:]
	recovery := f.recovery(t, ctx)
	var err error
	if link.Purpose == coresecurity.LinkInvitation {
		_, err = recovery.Accept(ctx, token, password)
	} else {
		_, err = recovery.Reset(ctx, token, password)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, contracts.ErrTokenInvalid):
		return errs.Wrap(err, errs.NotFound, "access.link.not_found")
	default:
		t.Fatalf("Redeem(%s link of %d) in realm %d: %v", link.Purpose, link.Account, tenant, err)
		return nil
	}
}

// Session opens a guard session for the active account id of tenant's
// realm, stamped with its current password hash, and checks it with
// Defender's Identity.
func (f *accountsFixture) Session(t *testing.T, tenant scope.TenantID, id scope.ActorID) func() error {
	t.Helper()
	users, where := realmTable(tenant, "users")
	var hash string
	if err := f.store.DB.Raw(`SELECT password FROM `+users+` WHERE `+where+` AND id = ?`, uint(id)).Scan(&hash).Error; err != nil || hash == "" {
		t.Fatalf("account %d: %q, %v", id, hash, err)
	}
	req := signedInWith(t, f.store, tenant, uint(id), hash)
	ctx := scope.WithTenant(context.Background(), tenant)
	return func() error {
		_, err := Identity{}.Authenticate(ctx, req)
		return err
	}
}

func TestAccountsContract(t *testing.T) {
	for _, mailing := range []bool{true, false} {
		t.Run("mail_ready="+strconv.FormatBool(mailing), func(t *testing.T) {
			contracttest.Accounts(t, func(t *testing.T) contracttest.AccountsFixture {
				return &accountsFixture{store: storetest.Open(t, nil), mail: &mailbox{}, mailing: mailing}
			})
		})
	}
}
