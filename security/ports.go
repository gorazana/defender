package security

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	contractshttp "github.com/goravel/framework/contracts/http"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/kernel/subject"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

// The four security ports Defender provides (ADR-23 R39). Each is bound by
// its own provider (providers.IdentityProvider, PermissionsProvider,
// CatalogueProvider, AccountsProvider). The realm is always the tenant in
// scope: tenant 0 is the installation's accounts and catalogue.

func unauthenticated() error {
	return errs.New(errs.Unauthenticated, "access.identity.unauthenticated", "access.access_unauthenticated")
}

// unavailable classifies a store failure: never "signed out" (PERF-F2).
func unavailable(err error) error {
	return errs.Wrap(err, errs.Unavailable, "access.identity.unavailable")
}

// Identity is Defender's security.identity: the session of the realm's
// guard ("user" for the installation, "tenant_<id>" in a tenant), valid while
// its account is active, its password unchanged since sign-in and its
// session-index entry open; a validated bearer token is a Service actor and
// the active support session of a tenant request a Support actor.
type Identity struct{}

var _ coresecurity.Identity = Identity{}

// Authenticate answers errs.Unauthenticated for no or an invalid session and
// errs.Unavailable when a store cannot answer. On an HTTP request it is the
// same check, memoised per request, as Sessions.UserID. The order is fixed
// (ADR-23 R59.7.3): a bearer token; then a support session value, which never
// falls through to the member guard; then the realm's guard.
func (Identity) Authenticate(ctx context.Context, req coresecurity.Request) (scope.Actor, error) {
	if actor, handled, err := corehttp.BearerIdentity(ctx); handled {
		if errors.Is(err, corecontracts.ErrAPIUnavailable) {
			return scope.Actor{}, unavailable(err)
		}
		if err != nil || actor.ID == 0 {
			return scope.Actor{}, unauthenticated()
		}
		return scope.Actor{ID: scope.ActorID(actor.ID), Kind: scope.Service}, nil
	}
	if req != nil {
		if session := req.Session(corecontracts.SupportSessionKey); session != "" {
			support, ok := supportSession(ctx, session)
			if !ok || support.OperatorID == 0 {
				return scope.Actor{}, unauthenticated()
			}
			return scope.Actor{Kind: scope.Support, ID: scope.ActorID(support.OperatorID)}, nil
		}
	}
	var id uint
	var err error
	if _, sessionErr := sessionRequest(ctx); sessionErr == nil {
		id, err = (&Sessions{}).UserID(ctx)
	} else {
		id, err = viewUserID(ctx, req)
	}
	switch {
	case errors.Is(err, contracts.ErrUserNotFound):
		return scope.Actor{}, unauthenticated()
	case err != nil && coredatabase.Aborted(ctx, err):
		return scope.Actor{}, err
	case err != nil:
		return scope.Actor{}, unavailable(err)
	case id == 0:
		return scope.Actor{}, unauthenticated()
	}
	return scope.Actor{ID: scope.ActorID(id), Kind: scope.User}, nil
}

// guardOf names the session guard of the realm in ctx.
func guardOf(ctx context.Context) string {
	if name, err := tenantGuardName(ctx); err == nil {
		return name
	}
	return landlordGuard
}

// viewUserID is Sessions.UserID for a request that is not a Goravel HTTP
// context: the same account, password stamp and session-index checks on the
// session values req carries, without the per-request memo.
func viewUserID(ctx context.Context, req coresecurity.Request) (uint, error) {
	if req == nil {
		return 0, contracts.ErrUserNotFound
	}
	guard := guardOf(ctx)
	id, err := parseGuardID(req.Session("auth_" + guard + "_id"))
	if err != nil {
		return 0, contracts.ErrUserNotFound
	}
	var active bool
	var hash string
	if scope.From(ctx).Tenant == 0 {
		active, hash, err = repositories.NewUsers().Credential(ctx, id)
	} else {
		var credential func(uint) (bool, string, error)
		if credential, err = memberCredential(ctx); err == nil {
			active, hash, err = credential(id)
		}
	}
	if err != nil {
		return 0, err
	}
	want, err := credentialStamp(guard, id, hash)
	if err != nil {
		return 0, err
	}
	stored := req.Session(credentialKey(guard))
	if !active || stored == "" || !hmacEqual(stored, want) {
		return 0, contracts.ErrUserNotFound
	}
	device := req.Session(deviceKey(guard))
	if device == "" {
		return 0, contracts.ErrUserNotFound
	}
	open, err := Devices().Touch(ctx, device, id, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	if !open {
		return 0, contracts.ErrUserNotFound
	}
	return id, nil
}

// Permissions is Defender's security.permissions. Grants are whole-tenant
// only (ADR-23 R44): Where is (nil, true) when Allows and (nil, false)
// otherwise, and a subject only has to be a record of the tenant in scope.
type Permissions struct {
	// Accounts answers for user accounts by id (repositories.Authorization
	// when nil: the request's permission set, else the realm's grants).
	Accounts contracts.AccountPermissions
}

var _ coresecurity.Permissions = Permissions{}

func (p Permissions) Allows(ctx context.Context, permission string, subjects ...subject.Ref) (bool, error) {
	tenant := scope.From(ctx).Tenant
	for _, ref := range subjects {
		if ref.Tenant != tenant {
			return false, nil
		}
	}
	return p.allows(ctx, permission)
}

func (p Permissions) allows(ctx context.Context, permission string) (bool, error) {
	actor := scope.From(ctx).Actor
	if permission == "" || actor.ID == 0 {
		return false, nil
	}
	// A bearer request is attenuated by its token before anything else.
	if allowed, handled, err := corehttp.BearerPermission(ctx, uint(actor.ID), permission); handled {
		return allowed, err
	}
	switch actor.Kind {
	case scope.User:
		accounts := p.Accounts
		if accounts == nil {
			accounts = repositories.NewAuthorization()
		}
		return accounts.Allows(ctx, uint(actor.ID), permission)
	case scope.Support:
		// Only the operator's active session in this tenant and its granted
		// scope, never an account's grants (ADR-23 R59.7.3).
		support, ok := currentSupport(ctx)
		if !ok || support.OperatorID != uint(actor.ID) {
			return false, nil
		}
		method := ""
		if request, isHTTP := ctx.(contractshttp.Context); isHTTP && request != nil {
			method = request.Request().Method()
		}
		return support.Grants(permission, method), nil
	default:
		// Anonymous, System and a Service actor outside a bearer request
		// hold nothing (deny by default).
		return false, nil
	}
}

func (p Permissions) AllowsEach(ctx context.Context, permissions []string) (map[string]bool, error) {
	out := make(map[string]bool, len(permissions))
	for _, permission := range permissions {
		if _, done := out[permission]; done {
			continue
		}
		allowed, err := p.allows(ctx, permission)
		if err != nil {
			return map[string]bool{}, err
		}
		out[permission] = allowed
	}
	return out, nil
}

func (p Permissions) Where(ctx context.Context, permission string) ([]string, bool, error) {
	allowed, err := p.allows(ctx, permission)
	if err != nil {
		return nil, false, err
	}
	return nil, allowed, nil
}

// Accounts is Defender's security.accounts: the credential-free accounts of
// the realm in scope, and invitations by email. No password crosses the
// port: an invited account gets an unusable password and Defender's own
// invitation email; its owner chooses a password on the accept page.
type Accounts struct {
	Passwords contracts.PasswordHasher
	// Mail sends account email (AccountMail when nil).
	Mail contracts.AccountMail
	// Ready reports whether invitations can be sent in the realm of ctx
	// (InvitationsReady when nil). Without it every Invite is Unsupported.
	Ready func(ctx context.Context) bool
	// Compose renders the invitation email of the realm in ctx
	// (inviteCompose when nil).
	Compose func(ctx context.Context) (usecases.Compose, error)
	// Sent observes each background invitation send (tests).
	Sent func(error)
}

var _ coresecurity.Accounts = Accounts{}

func (a Accounts) Find(ctx context.Context, ids ...scope.ActorID) (map[scope.ActorID]coresecurity.Account, error) {
	wanted := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			wanted = append(wanted, uint(id))
		}
	}
	out := map[scope.ActorID]coresecurity.Account{}
	if len(wanted) == 0 {
		return out, nil
	}
	users, err := repositories.AccountsByID(ctx, wanted)
	if err != nil {
		return nil, err
	}
	for _, user := range users {
		out[scope.ActorID(user.ID)] = account(user)
	}
	return out, nil
}

func (a Accounts) ByEmail(ctx context.Context, email string) (coresecurity.Account, bool, error) {
	user, found, err := repositories.AccountByEmail(ctx, email)
	if err != nil || !found {
		return coresecurity.Account{}, false, err
	}
	return account(user), true, nil
}

func account(user domain.User) coresecurity.Account {
	return coresecurity.Account{ID: scope.ActorID(user.ID), Name: user.Name, Email: user.Email, Active: user.Active()}
}

func invalid(field string) error {
	return errs.New(errs.Invalid, "access.invitation.invalid", "access.access_invalid").
		With(errs.Field{Path: field, Code: "access.invitation.invalid_" + field})
}

// Invite creates an invited account in the realm in scope and sends it the
// invitation email (ADR-23 R43, R59.2). It answers errs.Unsupported to every
// invitation, before validating it, when invitations cannot be sent here.
func (a Accounts) Invite(ctx context.Context, inv coresecurity.Invitation) (scope.ActorID, error) {
	ready := a.Ready
	if ready == nil {
		ready = InvitationsReady
	}
	if !ready(ctx) {
		return 0, errs.New(errs.Unsupported, "access.invitation.unsupported", "access.access_unsupported")
	}
	name := coredomain.CleanName(inv.Name)
	email := strings.ToLower(strings.TrimSpace(inv.Email))
	switch {
	case name == "" || utf8.RuneCountInString(name) > 200:
		return 0, invalid("name")
	case !validEmail(email):
		return 0, invalid("email")
	case inv.Owner && scope.From(ctx).Tenant == 0:
		return 0, invalid("owner")
	case inv.Owner && len(inv.Grant) > 0:
		return 0, invalid("grant")
	}
	secret, err := usecases.RandomSecret()
	if err != nil {
		return 0, err
	}
	hash, err := a.Passwords.Make(secret)
	if err != nil {
		return 0, err
	}
	user := domain.User{Name: name, Email: email, PasswordHash: hash, Status: domain.StatusInvited}
	switch err := repositories.CreateInvited(ctx, &user, inv.Grant, inv.Owner); {
	case errors.Is(err, repositories.ErrEmailTaken):
		return 0, errs.New(errs.Conflict, "access.invitation.email_taken", "access.access_conflict").
			With(errs.Field{Path: "email", Code: "access.invitation.email_taken"})
	case errors.Is(err, repositories.ErrGrantOutsideCatalogue):
		return 0, invalid("grant")
	case err != nil:
		return 0, err
	}
	render := a.Compose
	if render == nil {
		render = inviteCompose
	}
	compose, err := render(ctx)
	if err != nil {
		return scope.ActorID(user.ID), err
	}
	mailer := a.Mail
	if mailer == nil {
		mailer = AccountMail{}
	}
	var users contracts.UserRepository = repositories.NewUsers()
	if scope.From(ctx).Tenant != 0 {
		member, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return scope.ActorID(user.ID), err
		}
		users = member
	}
	links := &usecases.Recovery{Users: users, Passwords: a.Passwords, Tokens: repositories.AccountStore{}, Mail: mailer, Detach: DetachAccountSend, Sent: a.Sent}
	if err := links.Invite(ctx, &user, compose); err != nil {
		return scope.ActorID(user.ID), err
	}
	return scope.ActorID(user.ID), nil
}

func validEmail(email string) bool {
	parsed, err := mail.ParseAddress(email)
	return err == nil && parsed.Address == email && len(email) <= 254
}

// InvitationsReady decides, for the whole realm, whether invitations are
// possible (ADR-23 R59.7.5). It is the only predicate for Accounts.Invite,
// the users page's "Invite by email" and member invitations:
//
//	mailer at notify.mailer                        app.env         invitations
//	none                                           any             no
//	MailDeliveryStatus, DeliveryConfigured true    any             yes
//	MailLog (and not configured as above)          not production  yes
//	MailLog (and not configured as above)          production      no
//	anything else (or a DeliveryConfigured error)  any             no
//
// Production is app.env trimmed equal to "production" ignoring case; an
// absent or empty app.env counts as production (Goravel's default).
func InvitationsReady(ctx context.Context) bool {
	mailer, err := facades.Resolve[corecontracts.Mailer](corecontracts.MailerBinding)
	if err != nil || mailer == nil {
		return false
	}
	return invitationsReady(ctx, mailer, facades.Config().GetString("app.env"))
}

func invitationsReady(ctx context.Context, mailer corecontracts.Mailer, env string) bool {
	if mailer == nil {
		return false
	}
	if status, ok := mailer.(corecontracts.MailDeliveryStatus); ok {
		if configured, err := status.DeliveryConfigured(ctx); err == nil && configured {
			return true
		}
	}
	if _, keeps := mailer.(corecontracts.MailLog); keeps {
		return !production(env)
	}
	return false
}

// production reads app.env as core does (ADR-23 R41): empty is production.
func production(env string) bool {
	env = strings.TrimSpace(env)
	return env == "" || strings.EqualFold(env, "production")
}

// tenantURLsBinding resolves Tenancy's optional tenancy.urls capability.
const tenantURLsBinding = "tenancy.urls"

// tenantURLs is the part of tenancy.urls Defender uses (the consumer owns
// the interface): an absolute URL on the primary domain of the tenant in
// ctx's scope.
type tenantURLs interface {
	URL(ctx context.Context, path string) (string, error)
}

// inviteCompose renders the invitation email; in a tenant the link is the
// tenant's own address when Tenancy offers one (tenancy.urls), so an owner
// invited from the installation host accepts on the tenant host.
func inviteCompose(ctx context.Context) (usecases.Compose, error) {
	if scope.From(ctx).Tenant == 0 {
		return InviteMail(ctx), nil
	}
	urls, err := facades.Resolve[tenantURLs](tenantURLsBinding)
	if err != nil {
		return InviteMail(ctx), nil
	}
	base, err := urls.URL(ctx, "/invitation/")
	if err != nil {
		return nil, err
	}
	params := map[string]any{"name": facades.Config().GetString("app.name")}
	return func(token string) (string, string) {
		return corehttp.Text(ctx, "access.mail_invite_subject", params), corehttp.Text(ctx, "access.mail_invite_body", params) + "\n\n" + base + token + "\n\n" + corehttp.Text(ctx, "access.mail_ignore", params)
	}, nil
}

// AccountChecker is Defender's internal contracts.AccountPermissions: it
// answers like Permissions for the actor in scope (bearer attenuation and
// support sessions included) and from the realm's grants for any other
// account.
type AccountChecker struct{}

var _ contracts.AccountPermissions = AccountChecker{}
var _ contracts.AccountPermissionBatch = AccountChecker{}

func (AccountChecker) Allows(ctx context.Context, userID uint, permission string) (bool, error) {
	if userID == 0 {
		return false, nil
	}
	if self(ctx, userID) {
		return Permissions{}.allows(ctx, permission)
	}
	if allowed, handled, err := corehttp.BearerPermission(ctx, userID, permission); handled {
		return allowed, err
	}
	return repositories.NewAuthorization().Allows(ctx, userID, permission)
}

// self reports whether userID names the actor in scope: its account
// (scope.Actor.Account), or, for a Service actor, its id. A support actor
// is no account of the tenant (ADR-23 R59.7.2): controllers pass 0 for it,
// and an account id equal to the operator id is that member's.
func self(ctx context.Context, userID uint) bool {
	actor := scope.From(ctx).Actor
	if account, ok := actor.Account(); ok {
		return uint(account) == userID
	}
	return actor.Kind == scope.Service && uint(actor.ID) == userID
}

// AllowsEach answers like Allows for every account, with one batch for the
// accounts other than the actor in scope.
func (c AccountChecker) AllowsEach(ctx context.Context, users []uint, permission string) (map[uint]bool, error) {
	out := map[uint]bool{}
	rest := make([]uint, 0, len(users))
	_, bearer, _ := corehttp.BearerIdentity(ctx)
	for _, id := range users {
		if id == 0 {
			continue
		}
		// A support actor is not an account: ids in a batch are accounts of
		// the realm, so member id == operator id never reads the session.
		if account, ok := scope.From(ctx).Actor.Account(); bearer || (ok && uint(account) == id) {
			allowed, err := c.Allows(ctx, id, permission)
			if err != nil {
				return map[uint]bool{}, err
			}
			out[id] = allowed
			continue
		}
		rest = append(rest, id)
	}
	if len(rest) == 0 {
		return out, nil
	}
	found, err := repositories.NewAuthorization().AllowsEach(ctx, rest, permission)
	if err != nil {
		return map[uint]bool{}, err
	}
	for _, id := range rest {
		out[id] = found[id]
	}
	return out, nil
}
