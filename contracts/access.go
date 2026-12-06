// access.go: Defender's own account contracts, taken over from core in step 14
// (ADR-23 R49). Other modules import them from this package.
//
// Contract            Binding key                 Implemented by  Used by
// PermissionDirectory PermissionDirectoryBinding  Defender        Support
// ExternalIdentities  ExternalIdentitiesBinding   Defender        SSO
// SignInOptions       SignInOptionsBinding        SSO             Defender (sign-in pages)
// MemberAccounts      MemberAccountsBinding       Defender        Directory ("Give access"), modules with automatic accounts (InviteAutomatically)
// AccountPersonLinks  AccountPersonLinksBinding   Directory       Defender (MemberAccounts, the users page); consumer-owned port of Defender
package contracts

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/security"
)

// PermissionDirectoryBinding resolves PermissionDirectory. Access binds it.
const PermissionDirectoryBinding = "access.permission_directory"

// PermissionDirectory reads the tenant realm in ctx's trusted kernel scope:
// the permissions installed there and the active accounts that hold one
// (directly or through a role), for choosing grants and notice recipients.
// Callers hold the tenant operation lock.
type PermissionDirectory interface {
	Installed(ctx context.Context) ([]security.Permission, error)
	Holders(ctx context.Context, permission string) ([]uint, error)
}

// LandlordAccountsBinding resolves the installed identity provider's landlord

// ExternalIdentities is Access's trusted internal SSO port. The caller verifies
// OIDC and supplies policy from the provider in this exact resolved realm.
const ExternalIdentitiesBinding = "access.external_identities"

var ErrExternalIdentity = errors.New("external identity rejected")
var ErrSSORequired = errors.New("SSO is required")

type VerifiedExternalIdentity struct {
	Subject, Email, Name string
	EmailVerified        bool
}
type ExternalProviderPolicy struct {
	ProviderID, ProviderLabel string
	AllowedDomains            []string
	CreateAccounts            bool
	DefaultRoleID             uint
}
type ExternalSignIn struct {
	UserID     uint
	PendingMFA bool
	Linked     bool
	Created    bool
}
type ExternalLink struct {
	ProviderID, ProviderLabel, Subject string
	UserID                             uint
	CreatedAt                          string
}
type ExternalAccount struct {
	ID          uint
	Name, Email string
}
type ExternalRole struct {
	ID   uint
	Name string
}
type SSOPolicy struct {
	Required         bool
	BreakGlassUserID uint
}
type ExternalIdentities interface {
	SignIn(context.Context, VerifiedExternalIdentity, ExternalProviderPolicy) (ExternalSignIn, error)
	Links(context.Context, uint) ([]ExternalLink, error)
	Unlink(context.Context, string, string) error
	BreakGlassAccounts(context.Context) ([]ExternalAccount, error)
	Roles(context.Context) ([]ExternalRole, error)
	ValidateRole(context.Context, uint) error
	Policy(context.Context) (SSOPolicy, error)
	// enabledProviders comes from SSO's current-realm provider store, never input.
	ConfigurePolicy(context.Context, SSOPolicy, int) error
	CheckProviderDisable(context.Context, int) error
	// Privacy callers authorize their job before using these internal methods.
	ExportLinks(context.Context, uint) ([]ExternalLink, error)
	EraseLinks(context.Context, uint) error
}

// SignInOptions supplies optional, safe current-realm login metadata.
const SignInOptionsBinding = "access.sign_in_options"

type SignInOption struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}
type SignInOptions interface {
	Options(context.Context) ([]SignInOption, error)
}

// MemberAccountsBinding resolves MemberAccounts. Access binds it.
const MemberAccountsBinding = "access.member_accounts"

// MemberAccountLinkPermission is Access's permission that linking an
// existing account to a person needs, with the account inside the actor's
// authority (MemberAccounts.CanManageAccount).
const MemberAccountLinkPermission = "access.users.update"

// MemberAccountsPermission is Access's user-management permission that
// creating an account for a person needs. A caller checks it (by name, with
// its own Gate) before calling InviteMember, and InviteMember checks it
// again for MemberInvite.Actor.
const MemberAccountsPermission = "access.users.invite"

// Account statuses reported by MemberAccounts.
const (
	MemberAccountActive   = "active"
	MemberAccountInactive = "inactive"
	MemberAccountInvited  = "invited"
)

// MemberInvite asks Access to create a sign-in account for a person of the
// tenant in ctx and to send it the emailed invitation, in which its owner
// chooses a password. Nobody sets or sees that password.
//
//   - Email is required; Name is the account's display name (required).
//   - Locale ("en", "fr") is the language of the invitation email; empty
//     uses the request's.
//   - PersonID is the Directory person the account is for. When it is set
//     and Directory is installed, the account is linked to that person in
//     the same call (AccountPersonLinks).
//   - RoleKeys are role machine names ("member"); each must exist and be
//     a role Actor may give (Access's administration rules).
//   - Actor is the account that asks; it must hold MemberAccountsPermission.
type MemberInvite struct {
	Email    string
	Name     string
	Locale   string
	PersonID string
	RoleKeys []string
	Actor    uint
}

// MemberAccount is a tenant account as MemberAccounts reports it. It never
// carries a credential.
type MemberAccount struct {
	ID     uint
	Name   string
	Email  string
	Status string
}

// MemberInvitation is what InviteMember did: the account, and whether the
// invitation email was handed to a configured mail delivery. Sent is false
// when no delivery is configured, the person's email limit was reached or
// issuing the link failed: the account and its link are kept, and the
// invitation can be resent from the users page.
type MemberInvitation struct {
	AccountID uint
	Sent      bool
}

// MemberRole is a role an actor may give: Key is the machine name, Label
// the tenant's title for it.
type MemberRole struct {
	Key         string
	Label       string
	Description string
}

var (
	// ErrMemberInviteForbidden: the actor lacks MemberAccountsPermission,
	// or asked for a role it may not give.
	ErrMemberInviteForbidden = errors.New("the actor may not create this account")
	// ErrMemberInviteInvalid: a missing or malformed email or name, or an
	// unknown role.
	ErrMemberInviteInvalid = errors.New("a valid email, name and known roles are required")
	// ErrMemberInviteConflict: this person was already given an account with
	// other details (another email, name, language or roles). Nothing changed.
	ErrMemberInviteConflict = errors.New("this person was already invited with other details")
	// ErrMemberEmailTaken: another account already uses the email. The
	// error is a *MemberEmailTakenError that names that account. It is never
	// linked automatically: an administrator links it explicitly.
	ErrMemberEmailTaken = errors.New("another account already uses this email")
	// ErrMemberPersonLinked: the person is already linked to another account.
	ErrMemberPersonLinked = errors.New("the person is already linked to another account")
	// ErrMemberAccountLinked: the account is already linked to another person.
	ErrMemberAccountLinked = errors.New("the account is already linked to another person")
	// ErrMemberPersonMissing: no person of the tenant has this ID.
	ErrMemberPersonMissing = errors.New("no person has this ID")
	// ErrMemberLinksUnavailable: a person was named but no module links
	// accounts to people (Directory is not installed).
	ErrMemberLinksUnavailable = errors.New("accounts cannot be linked to people here")
)

// MemberEmailTakenError is ErrMemberEmailTaken with the account that holds
// the email, so the caller can offer to link it instead.
type MemberEmailTakenError struct {
	Email     string
	AccountID uint
}

func (e *MemberEmailTakenError) Error() string {
	return fmt.Sprintf("%s: %s (account %d)", ErrMemberEmailTaken, e.Email, e.AccountID)
}

func (e *MemberEmailTakenError) Is(target error) bool { return target == ErrMemberEmailTaken }

// MemberAccounts creates and reads tenant accounts for people, in the tenant
// of ctx's trusted kernel scope (it refuses outside a tenant).
//
// InviteMember is idempotent on PersonID: a repeat of the same request
// (email, name, language and roles compared as a whole) returns the same
// account, sends no second email and repairs a missing link, provided the
// actor may still manage that account and its email is still the one
// recorded; otherwise, and for a different request for the same person, it
// is ErrMemberInviteConflict. Locale must be one of the configured locales. Without PersonID
// every call creates an account. An email already used by another account
// is a *MemberEmailTakenError, never a silent link. The account is created
// invited (it cannot sign in until its owner accepts the emailed link and
// chooses a password), with the roles asked, and the creation, the
// invitation and the link are audited.
//
// AccountOf and AccountByEmail read one account (found=false when there is
// none); GrantableRoles lists the roles actor may give. These reads check no
// permission: callers authorize their own operation.
//
// CanManageAccount reports whether actor may link that account to a person:
// actor holds MemberAccountLinkPermission, the account is inside the
// actor's authority (Access's administration rules) and it is not the
// actor's own account (an administrator links that). Every path that links
// an existing account asks it first.
type MemberAccounts interface {
	InviteMember(ctx context.Context, invite MemberInvite) (MemberInvitation, error)
	CanManageAccount(ctx context.Context, actor, accountID uint) (bool, error)
	AccountOf(ctx context.Context, accountID uint) (account MemberAccount, found bool, err error)
	AccountByEmail(ctx context.Context, email string) (account MemberAccount, found bool, err error)
	GrantableRoles(ctx context.Context, actor uint) ([]MemberRole, error)
}

// AccountPersonLinksBinding resolves AccountPersonLinks. Directory binds it;
// Access consumes it and degrades (no person links) when it is absent.
const AccountPersonLinksBinding = "directory.account_links"

// AccountPersonLink links one account to one person.
type AccountPersonLink struct {
	PersonID  string
	AccountID uint
	// Actor is the account recorded as the author (0 for a system job).
	Actor uint
}

// AccountPersonLinks is a trusted capability, implemented by the module that
// keeps people (Directory), for the tenant of ctx's kernel scope: it checks no
// viewer permission, so callers authorize their own operation. A person has
// at most one account and an account at most one person.
//
//   - PersonOf returns the person linked to the account ("" when none);
//     PeopleOf does the same for many accounts (a missing key: none).
//   - AccountOfPerson returns the account linked to the person (0 when none)
//     or ErrMemberPersonMissing.
//   - LinkAccount links them; linking the same pair again is a no-op. It
//     refuses with ErrMemberPersonLinked, ErrMemberAccountLinked or
//     ErrMemberPersonMissing, changing nothing, and is audited.
//   - UnlinkAccount forgets the account's person, if any (Access calls it
//     when it deletes or erases the account); idempotent and audited.
//
// A link to an account that no longer exists counts as no link.
type AccountPersonLinks interface {
	PersonOf(ctx context.Context, accountID uint) (string, error)
	PeopleOf(ctx context.Context, accountIDs []uint) (map[uint]string, error)
	AccountOfPerson(ctx context.Context, personID string) (uint, error)
	LinkAccount(ctx context.Context, link AccountPersonLink) error
	UnlinkAccount(ctx context.Context, accountID, actor uint) error
}

// Automatic accounts per kind of person.
//
// A module that creates people (workers, participants, contacts) may offer
// to give each new person with an email a sign-in account. The offer is
// opt-in per organisation and per kind of person, through two tenant
// settings declared by the module:
//
//	<module>.accounts.auto[_<kind>]   bool, default false
//	<module>.accounts.roles[_<kind>]  role machine names, comma separated
//
// After writing the person, the module calls InviteAutomatically with
// its settings and member-account ports. The module never imports Access,
// and an email already used by an account is reported
// (ErrMemberEmailTaken), never linked: linking stays an explicit choice.

// AutoAccountKeys returns the two setting keys of one kind ("" for a module
// with a single kind of person).
func AutoAccountKeys(module, kind string) (auto, roles string) {
	suffix := ""
	if kind = strings.TrimSpace(kind); kind != "" {
		suffix = "_" + kind
	}
	return module + ".accounts.auto" + suffix, module + ".accounts.roles" + suffix
}

var autoRoleKey = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)

// NormaliseRoleKeys validates a comma-separated list of role machine names
// and returns it trimmed, lower-cased, deduplicated and sorted.
func NormaliseRoleKeys(value string) (string, error) {
	keys := ParseRoleKeys(value)
	for _, key := range keys {
		if !autoRoleKey.MatchString(key) {
			return "", fmt.Errorf("invalid role %q", key)
		}
	}
	if len(keys) > 20 {
		return "", errors.New("at most 20 roles")
	}
	return strings.Join(keys, ","), nil
}

// ParseRoleKeys splits a comma-separated list of role machine names
// (trimmed, lower-cased, deduplicated, sorted; empty entries dropped).
func ParseRoleKeys(value string) []string {
	out := []string{}
	for _, part := range strings.Split(value, ",") {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" && !slices.Contains(out, part) {
			out = append(out, part)
		}
	}
	slices.Sort(out)
	return out
}

// AutoAccount is one new person a module may give an account to.
type AutoAccount struct {
	Module   string
	Kind     string
	PersonID string
	Email    string
	Name     string
	Locale   string
	// Actor is the account whose action created the person; it must hold
	// MemberAccountsPermission (a system job, actor 0, never invites).
	Actor uint
}

// AutoAccountResult is what InviteAutomatically did. Invited is false when
// nothing was asked of Access. SkippedRoles are the setting's roles the
// creating actor may not give: they were left out (the caller logs them).
type AutoAccountResult struct {
	Invited      bool
	Invitation   MemberInvitation
	SkippedRoles []string
}

// InviteAutomatically invites the person when the organisation turned the
// kind's automatic accounts on: Invited=false with a nil error when the
// setting is off or unreadable, the email is empty, or accounts or settings
// is nil. Otherwise it is MemberAccounts.InviteMember with the setting's
// roles that the actor may give (GrantableRoles); the others are reported in
// SkippedRoles, never given. A module must not fail its own write on the
// error: it reports it (for example ErrMemberEmailTaken, to be linked by an
// administrator).
func InviteAutomatically(ctx context.Context, settings corecontracts.SettingsReader, accounts MemberAccounts, a AutoAccount) (AutoAccountResult, error) {
	if settings == nil || accounts == nil || strings.TrimSpace(a.Email) == "" || strings.TrimSpace(a.PersonID) == "" {
		return AutoAccountResult{}, nil
	}
	autoKey, rolesKey := AutoAccountKeys(a.Module, a.Kind)
	on, err := settings.Effective(ctx, autoKey)
	if err != nil {
		return AutoAccountResult{}, nil
	}
	if enabled, perr := strconv.ParseBool(strings.TrimSpace(on.Value)); perr != nil || !enabled {
		return AutoAccountResult{}, nil
	}
	roles := ""
	if v, err := settings.Effective(ctx, rolesKey); err == nil {
		roles = v.Value
	}
	var given, skipped []string
	if wanted := ParseRoleKeys(roles); len(wanted) > 0 {
		grantable, err := accounts.GrantableRoles(ctx, a.Actor)
		if err != nil {
			return AutoAccountResult{}, err
		}
		allowed := map[string]bool{}
		for _, r := range grantable {
			allowed[r.Key] = true
		}
		for _, key := range wanted {
			if allowed[key] {
				given = append(given, key)
			} else {
				skipped = append(skipped, key)
			}
		}
	}
	invitation, err := accounts.InviteMember(ctx, MemberInvite{Email: a.Email, Name: a.Name, Locale: a.Locale, PersonID: a.PersonID, RoleKeys: given, Actor: a.Actor})
	if err != nil {
		return AutoAccountResult{SkippedRoles: skipped}, err
	}
	return AutoAccountResult{Invited: true, Invitation: invitation, SkippedRoles: skipped}, nil
}

// AccountPermissions answers permission checks for accounts of the realm in
// ctx by id. It is Defender's internal, consumer-owned port (ADR-23 R49):
// Defender's own pages and jobs that check other accounts than the request's
// actor use it. Everyone else asks security.Permissions for the actor in
// scope. It is not a container binding.
type AccountPermissions interface {
	Allows(ctx context.Context, userID uint, permission string) (bool, error)
}

// AccountPermissionBatch is the optional batch form of AccountPermissions:
// Allows for several accounts in as few lookups as the store allows; a
// missing key means false.
type AccountPermissionBatch interface {
	AllowsEach(ctx context.Context, users []uint, permission string) (map[uint]bool, error)
}
