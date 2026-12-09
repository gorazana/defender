# Gorazana Defender

Standalone Go package `github.com/gorazana/defender`, extracted from
`elcomware/enterprise-starter` main at `d1e7d9d1d755615f44a76e916f890f6414802610`.
The module key remains `access`; the package version is `0.4.0`.
Defender 0.4 targets the Core 0.7 runtime line through its `^0.7` package
compatibility range. Its Go module pins the published Core candidate
`v0.6.3-0.20261202081911-c8146c6dbc63` at commit
`c8146c6dbc637c1775b857b06fa5e9d661be9fa1` for standalone verification.
Use the Core 0.7 CLI to install this version. Defender works by itself for
landlord sign-in, accounts, roles and permissions. Tenancy is an optional
companion package.

This minor release adopts Core's canonical `kernel/scope.Scope` and
`kernel/errs` classifications. Upgrade the application to the coordinated
Core 0.7 release and use the matching companion releases when Tenancy is
installed. Go remains pinned to 1.26.11 and Goravel to `v1.18.0`.

The following guide describes the module inside a consuming application.
Run application commands such as `go run . artisan ...` from that application's
root (for development, `.testbench/app`), rather than from this package.

# Access

Accounts, sign-in, sessions, roles, permissions and user administration for
the landlord and, when Tenancy is installed, every tenant.

## Security ports

Defender implements core's four security ports (`core/contracts/security`,
ADR-23 R39), each bound by its own provider that binds nothing else, so an
application can select another implementation of any one of them in
`config/core.go` (`core.capabilities`):

| Port | Binding | Provider | Implementation |
| --- | --- | --- | --- |
| `security.Identity` | `security.identity` | `providers.IdentityProvider` | `security.Identity`: the realm's session guard; a bearer token is a `Service` actor, a tenant's active support session a `Support` actor |
| `security.Permissions` | `security.permissions` | `providers.PermissionsProvider` | `security.Permissions`: whole-tenant grants (R44); `Where` is `(nil, true)` when allowed |
| `security.Catalogue` | `security.catalogue` | `providers.CatalogueProvider` | `repositories.Catalogue`: `Sync` (owner check, label upsert; in a tenant the owner role receives each added permission) and `Prune` (grants first, 500 ids per statement, `permission_role` then `permission_user` then the rows) |
| `security.Accounts` | `security.accounts` | `providers.AccountsProvider` | `security.Accounts`: `Find`, `ByEmail`, `Invite` (members with or without direct grants, tenant owners; no password crosses the port) |

The realm is the tenant in scope: tenant 0 reads and writes the installation
tables (`users`, `permissions`, …), a tenant its member tables through the
tenant database. Core calls `Catalogue.Sync` from `modules:apply`
(`authz.SyncCatalogues`) and `Prune` from `module:purge`; Gate abilities are
defined by core (`authz.Register`), not by Defender.

Defender's own account contracts (`MemberAccounts`, `AccountPersonLinks`,
`ExternalIdentities`, `SignInOptions`, `PermissionDirectory`, automatic
accounts) live in `github.com/gorazana/defender/contracts`.

Test support: `testing/accounttest` (`Owner`, `Accept`, `SignIn`,
`ResetPassword`) signs accounts in through Defender's real routes with links
from captured mail; `testing/browsertest` (`Configure`, `Seed`) prepares the
generated application's browser run, and `tests/e2e/sessions.setup.ts` signs
each realm in once per run.

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Concepts](#concepts)
- [Routes](#routes)
- [Permissions](#permissions)
- [Commands](#commands)
- [Configuration](#configuration)
- [Extending](#extending)
- [Testing](#testing)
- [Limitations](#limitations)
- [See also](#see-also)

## What it does

Access is the reference feature module. It owns its configuration, domain,
persistence, seeders, provider, routes and React pages, and it is registered
in `bootstrap/modules.go` like every other module.

- Sign-in, sign-out, optional public registration and own-password change,
  for browsers and JSON clients.
- Account recovery, email verification and one-time invitation and reset links.
- Two-step verification with authenticator and recovery codes.
- A session index per account, with sign-out of other browsers and nightly
  pruning.
- Roles and explicit permission grants, checked through Goravel Gate.
- The Users, Roles and Permissions workspace in the core launcher.
- Account profile images.
- External (OIDC) identity links and the tenant "SSO required" policy.
- The ports core uses for identity: permission checking, current identity,
  workspace actors, tenant owner accounts and tenant permission installation.

## Quick start

Once the coordinated Core `v0.7.0` and Defender `v0.4.0` tags have been
published through their release gates, create an application and add Defender:

```bash
go install github.com/gorazana/core/cmd/gorazana@v0.7.0
gorazana new myapp
cd myapp
gorazana add github.com/gorazana/defender@v0.4.0
```

Set the initial administrator in `.env`, then migrate and seed:

```bash
# .env
# AUTH_SEED_EMAIL=owner@example.test
# AUTH_SEED_PASSWORD=<a long password>
# AUTH_SEED_NAME=Administrator          # optional, this is the default

go run . artisan migrate                # users, roles, permissions, pivots, sessions, tokens
go run . artisan modules:apply          # owner-checked installation catalogues and module hooks
go run . artisan db:seed                # roles, then the seed account
npm run dev
```

When the application also installs Tenancy, prepare its account stores:

```bash
go run . artisan tenant:migrate --all   # member_* tables in shared storage and every tenant
go run . artisan modules:apply          # syncs every catalogue through security.catalogue
```

Open `/login` and sign in with the seed account. An account holding
`core.home.view` lands on the workspace home at `/dashboard`; any
other account lands on `/account`, and a direct request for `/dashboard`
returns HTTP 403. The seed account receives the `administrator` role, which
holds every registered permission, so it can open Users, Roles and
Permissions from the launcher.

A JSON client signs in with the session cookie and CSRF token:

```bash
# 1. Any GET starts a session and returns the token in X-CSRF-TOKEN.
TOKEN=$(curl -s -c jar.txt -D - -o /dev/null http://localhost:3000/login \
  | awk 'tolower($1)=="x-csrf-token:" {print $2}' | tr -d '\r')

# 2. Sign in. With two-step verification on, the answer is
#    202 {"message": "...", "two_factor": "/login/two-factor"}.
curl -s -b jar.txt -c jar.txt -H "X-CSRF-TOKEN: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"owner@example.test","password":"<password>"}' \
  http://localhost:3000/api/login

# 3. Read the current account: {"data": {...}}.
#    Sign-in regenerates the session and rotates the CSRF token, so the token
#    from step 1 no longer works. Take the new one from this GET.
TOKEN=$(curl -s -b jar.txt -c jar.txt -D - -o /dev/null http://localhost:3000/api/me \
  | awk 'tolower($1)=="x-csrf-token:" {print $2}' | tr -d '\r')
curl -s -b jar.txt http://localhost:3000/api/me

# 4. Sign out with the fresh token.
curl -s -b jar.txt -c jar.txt -H "X-CSRF-TOKEN: $TOKEN" -X POST \
  http://localhost:3000/api/logout
```

The response to a write carries the token that was valid when the request
started. After sign-in, the two-step challenge or sign-out, fetch the new
token with any GET before the next write.

## Concepts

### Module layout

| Folder | Holds |
| --- | --- |
| `contracts` | Ports: user repository, password hashing, session, user directory, roles, permissions, sign-ins, plus repository errors |
| `usecases` | Framework-independent operations: register, login, logout, current user, change password, recovery, devices, two-step verification, user and role administration |
| `domain` | User data and rules, TOTP, avatars; no Goravel or GORM |
| `database/entities`, `database/mappers`, `database/repositories` | ORM records, entity ↔ domain mappers and the port implementations |
| `database/migrations` (and `tenant/`), `database/seeders`, `database/factories` | Schema, native seeders and test factories |
| `security` | Goravel adapters: passwords, sessions, the tenant guard, mail, two-step verification, support actors |
| `gates` | Registers each catalogue permission as a Gate ability |
| `http/controllers`, `http/requests`, `http/middleware`, `http/props` | HTTP coordination, request validation, throttling and the password-change hold, tygo-generated props |
| `providers`, `routes`, `config` | Goravel integration |
| `resources/js` | React pages (`pages/auth`, `pages/admin`), `components`, `layouts/AuthLayout.tsx`, `routes.generated.ts` |
| `tests/feature` | Feature tests: views, administration, recovery, sessions, two-step verification, external identities |

Root `tests/e2e` holds Playwright smoke tests that use disposable native
fixtures.

### Layers

- Controllers coordinate the HTTP flow. They choose statuses, payloads, React
  components and redirects; they hold no authentication or persistence rules.
  Shared `core/http` helpers handle response negotiation, session CSRF tokens
  and namespaced form flash data. There is no auth presenter.
- Use cases receive `contracts.UserRepository`, `contracts.PasswordHasher` and
  `contracts.Session` as needed. They take Go's `context.Context`, never a
  Goravel context or facade. Administration use cases (`ManageUsers`,
  `ManageRoles`, `PermissionCatalogue`, `ChangePassword`) also take an
  explicit actor ID. Their ports are `contracts.UserDirectory`,
  `contracts.RoleRepository` and `contracts.PermissionRepository`;
  `contracts.SignIns` records sign-ins.
- `AccessProvider` constructs the use cases and injects them into the
  controllers; the controller constructors only assign these dependencies.
  `contracts/contracts.go` declares the hashing port;
  `http/controllers/access_controller.go` owns HTTP coordination.
- The stateless `security.Sessions` adapter resolves the request-bound guard
  and handles session and cookie mechanics.
- Repositories implement the ports, return domain users and never import the
  use-case package. There is no `app`, `actions` or `queries` wrapper layer.
- Domain users carry their roles and direct permissions as data. They perform
  no Gate checks; authorization is Goravel Gate's responsibility.
- Domain types carry no GORM tags. Public domain fields declare their JSON
  shape; password hashes are never serialised.
- Goravel already supplies date, time and string utilities; the module does
  not duplicate them.

### Landlord and tenant accounts

The landlord flows require only Core and Defender. Installing Tenancy adds
tenant routing and scoped stores; Defender imports no Tenancy package and
declares its database, operation and URL capabilities as optional bindings.
Account storage and the `access.*` permission catalogue remain owned by Defender.

| | Landlord | Tenant |
| --- | --- | --- |
| Guard | native `user` session guard | custom `tenant` guard (`tenant-session` driver) |
| Tables | `users`, `roles`, `permissions`, `role_user`, `permission_role`, `permission_user` | `member_users`, `member_roles`, `member_permissions`, `member_role_user`, `member_permission_role`, `member_permission_user` |
| Migrations | `go run . artisan migrate` | `go run . artisan tenant:migrate` |

- The tenancy Domains middleware installs the trusted tenant scope before
  sign-in. Access then builds request-scoped repositories and uses the
  `tenant` guard. Guard session keys include the tenant ID, and identity reads
  check that the user still exists in that store. Tenant sessions and
  landlord accounts never stand in for each other.
- Tenant repositories use core's `database.Scoped(ctx)` (entities embed
  `database.Owned`); every query and grant join is constrained by `tenant_id`. Tenant migrations register their table
  definitions with the provider.
- Pivot tables have composite primary keys and cascading foreign keys.
- The landlord users migration (`20261106210000_create_access_users_table`)
  also adds `name`, `email`, `password`, `created_by` and `updated_by` when an
  earlier starter migration already created an empty `users` table without
  them.
- `security.Accounts.Invite` with `Owner: true` (in the tenant's scope)
  creates the tenant's owner, invited, with the `owner` role. The role holds
  every permission of the tenant's catalogue, and `Catalogue.Sync` grants it
  each permission it adds later. Nothing is copied from the installation
  realm, and the owner chooses a password on the invitation page; owner
  recovery is the normal password reset. Later tenant account
  administration reuses the same use cases and pages with scoped adapters.
- Tenant transfers include password hashes and all grants.
- Landlord and tenant use the same `/login`, `/account` and `/logout` paths on
  their own hosts. No tenant ID or prefix in the request selects a tenant.

### Authorization

- `facades.Gate(ctx).Allows("access.users.view", nil)` checks role and direct
  grants. It denies missing grants, unknown abilities, a missing identity and
  lookup errors. There is no wildcard or role-name bypass.
- Core defines one Gate ability per declared permission (`authz.Register`)
  and answers it through `security.permissions`, Defender's `Permissions`.
- Checks read a permission set held for the current request or job attempt
  (`core/authz/permissionset`). One statement loads an actor's names per
  realm. Grants changed by another request apply from the next request or
  attempt; a request always sees its own changes.
- Every repository method that writes account existence, status, password,
  role membership, grants or the catalogue starts with
  `defer grantsChanged(ctx)` (`database/repositories/grants.go`).
  `TestGrantWritersDropThePermissionSets` enforces this. A credential change
  in the request also drops the sets.
- The same cache keeps each actor's identity snapshot (name, email, status,
  roles). `security.SupportActors.Find` reads it; `grantsChanged` and
  `forgetValidated` drop it with the sets.
- An inactive account is granted nothing.
- `/account` renders inside the core workspace shell. It lists the current
  account's roles and its effective grants grouped by module, next to the
  own-password change form and the Security, Sessions and Profile sections.
- Pages receive controller-computed flags such as `CanViewDashboard`; they
  never replace the server check. `EffectivePermissions()` only aggregates
  data for display.
- Record ownership or tenant-scope rules belong in a separate Gate policy or
  ability that receives the resource. A generic permission alone is not an
  ownership decision.

### Roles and seed data

- Role machine names are stable internal identifiers and cannot change after
  creation, because seeders and integrations refer to them. `DisplayName` and
  the description stay editable, so a tenant can give a role its own title.
- `AccessRoleSeeder` creates only `administrator` (explicit grants for every
  registered permission) and `member` (no grants). Products seed their own
  roles.
- Tenant owners get the `owner` role when the tenant is provisioned.
- Public registration creates no privileged grants.
- Seeding is idempotent: it does not duplicate roles, grants or users, and it
  keeps existing passwords. The seed account receives `administrator` even
  when it already exists.
- Without `AUTH_SEED_EMAIL` and `AUTH_SEED_PASSWORD` the user seeder skips;
  setting only one is an error. No default login or sample accounts are
  seeded.

### Account status

Accounts are `active`, `inactive` or `invited`.

- Deactivation is reversible and keeps roles and history. Sign-in is refused
  after the password matches, so it never reveals whether an address exists.
  The workspace shell and `/api/me` treat the session as signed out on the
  next request, and the account's session entries end.
- Nobody can deactivate or delete their own account, or delete a role they
  hold.
- Successful sign-ins record `last_sign_in_at`, shown as "Last active".
- The `status` and `last_sign_in_at` columns are added by the landlord
  migration `AddUserStatus` and, for tenant accounts, by the tenant migration
  `AddMemberUserStatus`; both columns are listed in the `member_users`
  manifest.
- Sign-in answers never reveal whether an account exists, is deactivated or
  is invited: all say "invalid email or password". The audit trail keeps the
  reason.

### Administration rules

The use cases, not only the UI, prevent privilege escalation:

1. An administrator manages only users and roles whose access is a subset of
   their own effective permissions. More privileged accounts and roles are
   read-only to them, including password resets.
2. An administrator assigns only roles and permissions they hold. Forms show
   other options disabled; the server rejects them regardless.
3. Status changes and bulk role assignment follow the same rules: every
   selected account must be within the actor's authority, and a bulk role
   must be one the actor could grant individually.

Permissions are declared in code by each module. Administration assigns them
but never creates, renames or deletes them. Deleting a user removes their role
and direct-grant rows explicitly, because SQLite connections may not enforce
cascading foreign keys. Deleting an account also deletes its session entries,
tokens and profile image.

The administration pages use the core data-view standard (`DataTable`,
`Toolbar`, `RowMenu`, `Pagination`, `BulkBar` and a URL-backed `Drawer`).
View, create and edit open a drawer over the list. The drawer URL keeps the
list's search, filters, sort and page, so closing or saving returns to the
same view. Column and scrolling preferences stay in the browser; permissions,
filtering, sorting and writes stay on the server.

Browser writes post a `return` field with the list URL. It is accepted only
for the same list path. The response redirects there with a one-time
confirmation, or back to the drawer with flashed safe input and field errors.

### One-time account links (ADR-23 R62)

No password is ever generated for, chosen by, stored readable for, or shown
to anyone other than its owner. Administrators work only with one-time links.

- **Every new account is invited.** Creating a user (`access.users.create`)
  creates an `invited` account whose password is the hash of a discarded
  secret, and issues an invitation link valid for seven days.
- **Send reset link** (`access.users.reset_password`, granted by migration to
  every holder of `access.users.update`) issues a reset link valid for 24
  hours for an active account within the administrator's authority, never for
  oneself (`access.link.self`). It is the same mechanism as "Forgot
  password?" (`Recovery.IssueReset`, `MailOnly` for self-service,
  `ShowAndMail` for administrators): a newer link of either entry point
  invalidates the older ones, and completing it ends every session of the
  account. Two-step verification stays required.
- A link is shown **once**: browsers get it through a `corehttp.FlashSecret`
  value read by the next users page of the same realm (`linkReveal`); JSON
  clients get it in the issuing response only (`link`). It is also emailed
  when `security.MailReady` (the R59.7.5 table) holds. It never appears in old
  input, errors, notices, logs, audit records or the pending list.
- Pending invitations are listed for holders of `access.users.invite` with
  **New link** (every earlier link stops working) and **Withdraw** (the
  invited account is deleted). A pending reset link can be cancelled.
- A support session acts only within its session's grants, never on an
  owner-standing account. A bearer API credential never receives a link
  (`access.link.people_only`).
- Audit: `access.link.issued`, `access.link.revoked` and
  `access.link.redeemed`, with the purpose, expiry and whether it was mailed;
  never the token or the URL.
- Temporary passwords and forced password change (PWD-01) are gone. Accounts
  still flagged `password_change_required` lose their administrator-known
  password at the v0.9.0 migrations and need a reset link.

### Recovery, verification and invitations

- `/forgot-password` answers every address the same way. An active account
  receives a single-use reset link valid for 24 hours. `/reset-password/{token}`
  sets a new password once, revokes every session (credential stamp), marks
  the address verified and sends the `access.password_changed` security
  notice.
- `/account/verification` sends a link valid for 24 hours.
  `/verify-email/{token}` confirms the address once, and only while the account
  still has it.
- Every account an administrator creates is `invited` and cannot sign in.
  Its link is valid for seven days; `/invitation/{token}` lets the person
  choose a password, which activates the account, verifies the address and
  signs them in. Accounts created by a Data import are invited by email only
  (the import's status column applies only to existing accounts).
- Tokens are 256-bit random values. Only their SHA-256 hash is stored, in
  `account_tokens` (landlord) or `member_account_tokens` (tenant, constrained
  by `tenant_id`). A new token withdraws the person's earlier unused ones;
  tokens older than a week are removed when the next is issued.
- Each person receives at most three emails of a kind in fifteen minutes
  (`usecases.IssueLimit`), and the `access.recovery` limiter bounds requests
  per client address.
- Links are absolute. Tenant hosts use the request host, already matched
  exactly to one of the tenant's domains; everything else uses `APP_URL`, so a
  forged `Host` header cannot redirect a link.
- Emails go through the core `Mailer` port in the background, so response
  timing does not reveal accounts. Notifications implements the port (SMTP when
  `NOTIFY_MAIL=smtp`, otherwise the log transport). Without Notifications the
  email is not sent and the failure is logged.
- The account page's Security section shows verification state, the last
  password change and the last sign-in.

### Accounts for people

A sign-in account and a person record (Directory) are separate. Access links
them only through core ports, without importing Directory.

- **Give access** (on Directory's person page) calls the core
  `MemberAccounts.InviteMember` port (`access.member_accounts`). It creates an
  `invited` account (no password is set or shown; the owner chooses one from
  the emailed invitation link), gives it the roles asked
  within the actor's own authority, links it to the person through
  `AccountPersonLinks` (bound by Directory) and audits `access.user.created`
  and `access.user.invited` with the person ID.
- The caller checks `access.users.invite` (`MemberAccountsPermission`) and the
  port checks it again for the actor. Actor 0 (a system job) never invites.
- The port is idempotent on the person: `access_person_accounts` keeps the
  request each account was created from (email, name, language, roles). The
  same request returns the same account, repairs a missing link and sends no
  second email; another request for the same person is
  `ErrMemberInviteConflict`. Deleting or erasing the account removes the row.
- An email already used by another account is a `*MemberEmailTakenError`
  naming that account. It is never linked silently: Directory then offers
  **Link this account**, an explicit choice.
- When the link is refused (the person or the account is linked elsewhere),
  the account just created is deleted again.
- A repeat counts as the same request only while the actor may still manage
  the recorded account and its email is unchanged; otherwise it is a
  conflict. The invitation language must be a configured locale.
- When the invitation email cannot be sent (no configured delivery, the
  person's email limit, a token failure) the account and its link are kept,
  `MemberInvitation.Sent` is false, `access.user.invited` is not audited,
  and Directory's page links to the account on the users page, where
  **Resend invitation** sends it.
- Linking an existing account to a person, on every path, needs
  `MemberAccounts.CanManageAccount`: `access.users.update`, the account
  inside the actor's authority (the administration rules) and not the
  actor's own account. Directory's **Link this account**, its Linked account
  field and the users page all apply it; the users page also requires that
  the person is visible to the actor in the directory.
- Deleting or erasing an account removes its person link
  (`AccountPersonLinks.UnlinkAccount`); a link to an account that no longer
  exists counts as none.
- The users page shows each account's **Person record** when a module keeps
  people: **Open person record**, or **Create person record** (a
  `DirectoryWrites.WritePerson` under the reference `access` /
  `account:<id>`, then the link; needs `access.users.update` and
  `directory.people.create`) and **Link to a person** (a search of people
  without an account; needs `access.users.update` and
  `directory.people.update`). Audited as `access.user.person_linked`.
- Removing a person record does not delete or deactivate the account:
  deactivate it on the users page (**Deactivate**, or the bulk action) or
  delete it there.

### Sessions and sign-in history

- Every sign-in opens an entry in the realm's session index
  (`account_sessions` or `member_account_sessions`, constrained by
  `tenant_id`) and keeps its ID in the session. Identity checks require the
  entry to be open, so ending an entry signs that browser out on its next
  request, whatever the session driver. Activity is recorded at most once a
  minute.
- The account page lists signed-in browsers (browser and system summary,
  direct peer address, last activity, "This device"). It signs out one
  browser or every other one, and shows the 20 most recent sign-ins with how
  each ended. The user agent itself is not stored.
- Changing or resetting a password ends every entry; the browser that changed
  it signs in again. Deactivation ends them too.
- Before listing, the Sessions tab ends the person's own entries idle past the
  session lifetime, so a session that expired between pruning runs shows as
  "Expired after inactivity", never as signed in.

The `access.sessions_prune` job prunes the index. Its scheduled task has the
same key, platform scope, and runs nightly at 02:41 UTC (`41 2 * * *`); the
Jobs schedules page can change it. Each run:

- ends open entries not seen for longer than `SESSION_LIFETIME` plus the
  one-minute activity interval, with reason `expired`;
- deletes entries that ended more than 90 days ago
  (`usecases.SessionRetention`);
- covers the platform and every tenant. `usecases.SessionPruner` enters each
  tenant through `tenancy.Tenants.Enter` (operation lock and `scope.Scope`),
  walking `After` in pages of 100, skips a tenant that is unavailable
  (suspended, outside its licence, moving or deleted) until the next run, and fails the run for one tenant's
  error only after the others are done;
- touches at most 500 entries per statement (IDs read first, so the update or
  delete is bounded on SQLite and PostgreSQL) and at most 200 batches per step
  and realm. The rest waits for the next run.

An index on `(ended_at, last_seen_at)` (tenant:
`(tenant_id, ended_at, last_seen_at)`) keeps both selections a range scan.
Sign-in does not delete old entries itself.

### Two-step verification

- Authenticator codes follow RFC 6238 (SHA-1, 30-second steps, six digits,
  one step of drift), implemented with the standard library in
  `domain/totp.go`. Each accepted code's step is recorded, so a code never
  works twice.
- `/account/two-factor` is a wizard: confirm the current password, scan the QR
  code (drawn by `core/support/qr`, dark on light in both themes through the
  `code-dark` and `code-light` tokens) or type the key, enter a code, then
  keep ten recovery codes shown once. Afterwards it shows how many codes are
  left, replaces them or turns the feature off, each after the current
  password.
- The secret is encrypted with Goravel Crypt in `users.mfa_secret` or
  `member_users.mfa_secret`. Recovery codes are stored as SHA-256 hashes
  (purpose `recovery` in the account token tables) and each works once. The
  secret appears only on the owner's own scan step before confirmation, never
  in logs or later pages.
- Sign-in: after the password, the account is held in the regenerated session
  for five minutes and five codes. `/login/two-factor` accepts an
  authenticator code or a recovery code, and warns when recovery codes should
  be replaced. JSON clients receive `202 {"two_factor": "/login/two-factor"}`
  and post `code` to `/api/login/two-factor`.
- Policy: the `access.security.mfa_required` setting (everyone) or
  `access.security.mfa_roles` (holders of the listed role names), in platform
  and tenant scope, changed only with `access.security_policy.manage`. While
  the policy applies and the person has not enrolled, a Gate `Before` hook
  refuses every ability; the account page explains why and leads to setup.
  While it applies, the person cannot turn two-step verification off.
- Administrators with `access.users.reset_mfa` reset another person's setup
  from the user drawer (audited as `access.user.two_factor_reset`). The person
  receives the `access.two_factor_changed` security notice, which is also sent
  when they turn the feature on or off.

### External identities and required SSO

`access.external_identities` implements the core `ExternalIdentities` port.

- The caller must verify OIDC and pass the current host's stored provider
  policy. Access independently checks the provider and subject bounds, the
  verified email and the exact allowed domain for the first link.
- Existing links resolve only by provider and subject. Provider labels are
  display snapshots, never keys.
- Tenant just-in-time sign-up inserts the account, an explicit default role
  and the link in one transaction. Landlord just-in-time sign-up is not
  allowed. A conflicting concurrent insert fails without replacing another
  link or leaving a partial account; retry the sign-in after a transient
  database conflict.
- The bridge reuses Access sign-in, credential stamps, the session index and
  pending two-step verification. A held external sign-in is marked in the
  server session so its normal challenge can complete while the tenant
  requires SSO. Password sign-in, password-held two-step challenges and
  invitation sign-in enforce the tenant policy. A password reset may change
  the password but cannot authorise a password sign-in. The enrolment Gate
  hook still applies after SSO.

`member_sso_policy` defaults to optional SSO. Requiring SSO needs an enabled
provider and an active break-glass account explicitly granted
`sso.providers.manage`. Account and role edits that would remove that
recovery administrator or its grant roll back; turn the policy off or choose
another recovery administrator first.

Landlord links are stored in `access_external_identities`, tenant links in
`member_external_identities`.

### Rate limits

Access's `http/middleware.Throttle` applies Goravel RateLimiter named limits
to the sign-in, registration, password, two-step and recovery routes,
browser and JSON (including `GET /verify-email/{token}`). Sign-out, session
revocation, profile images and the `/admin/*` routes are not throttled.

| Limiter | Limits |
| --- | --- |
| `access.login` | 20/minute per peer; 5/minute per peer and normalised email; 30 per 15 minutes per account across all peers |
| `access.register` | 5/hour per peer |
| `access.password` | 5/minute per peer and session (own password, two-step setup) |
| `access.two_factor` | 30/minute per peer |
| `access.recovery` | 20 per 15 minutes per peer (reset, verification, invitation links) |

- Limits count attempts, including invalid submissions. Keys hash email
  combinations. Refusals answer 429 (an in-app visit goes back to the page
  with a notice) and are audited as `access.request.rate_limited`.
- The peer is the direct socket address; an IPv6 peer is grouped by its /64
  network. Forwarded headers are ignored until a verified proxy boundary is
  configured, so clients behind a proxy share that proxy's bucket.
- The default memory cache is per process and resets on restart.
  Multi-instance deployments set `CACHE_STORE=redis` (the installed
  goravel/redis driver; `CACHE_REDIS_CONNECTION` picks the `database.redis`
  connection, default `default`) together with `APP_MAINTENANCE_DRIVER=cache`.

Authentication throttles fail closed (docs digest D18). Goravel's own
`Throttle` logs a store error and lets the request through, so a cache outage
would silently lift every sign-in, registration, password and recovery limit.
Access's `Throttle` keeps the framework's keys, headers and refusal responses,
but first writes a short probe key to the cache store. It answers **503** with
`access.rate_limit_unavailable` and `Retry-After: 30` when the probe or a
token take fails. Without the probe the framework store would block on its
cache lock for the whole limit interval before reporting the outage.
Authentication availability therefore follows the cache store; this is
preferred to unthrottled password guessing.

### Security

- Goravel session authentication owns identity and session regeneration on
  sign-in. Logout also clears the remaining session state, rotates the CSRF
  token, rewrites the cookie and carries one clear-history flag to the login
  page it redirects to.
- CSRF protects every browser and JSON write. Browser forms include the
  session token; JSON clients make a GET first and send the returned
  `X-CSRF-TOKEN` header on state-changing requests.
- All Access routes use `core/http.SecurityHeaders()`: no-store caching,
  nosniff, frame denial, a same-origin referrer policy and a same-origin CSP
  that forbids inline scripts and style attributes. HSTS is added on direct
  TLS or when `SESSION_SECURE` is true.
- The password adapter uses Goravel Hash `Make` and `Check`, including dummy
  work for missing accounts. Passwords are never reversibly encrypted. Login
  and registration bound bcrypt passwords to 72 bytes
  (`domain.MaxPasswordBytes`).
- A successful sign-in re-hashes a password whose hash was made under an older
  hashing configuration (`Hash.NeedsRehash`: other bcrypt rounds, or a move to
  argon2id in `config/hashing.go`). The swap is compare-and-swap on the old
  hash and is not a password change (`password_changed_at` is unchanged).
  Because the credential stamp derives from the hash, the account's other
  sessions end with reason `rehashed`; the signing-in browser is stamped with
  the new hash.
- Goravel Crypt stays available through core facades for secrets that must be
  recovered; Access uses it only for the two-step secret. Do not rotate
  `APP_KEY` as routine cleanup.
- Request validation (`http/requests`) uses Goravel's built-in rules for
  transport shape, including `confirmed` for password confirmation (its
  message shows under `password_confirmation`) and `in:active,inactive` for
  account status, with messages from `corehttp.ValidationMessages` in the
  request's language. The 72-byte bound stays a byte check, because Goravel's
  `max:72` counts characters. Business invariants keep their domain
  validation with stable codes.
- Keep `SESSION_HTTP_ONLY=true`, `SESSION_SAME_SITE=lax` and
  `SESSION_SECURE=true` over HTTPS. Local HTTP development needs a non-secure
  cookie. Use a shared database or Redis session driver when running more
  than one app instance; see [Session](https://github.com/gorazana/core/blob/main/session/README.md).

### Profile images

The account Profile tab accepts PNG and JPEG images up to 2 MB and 2048
pixels per side (`domain.MaxAvatarBytes`, `domain.MaxAvatarDimension`).

- Access checks the decoded type and dimensions, normalises JPEG orientation
  and re-encodes the image to remove metadata and trailing content.
- Content lives in `account_avatars` or tenant-scoped `member_account_avatars`.
  One transaction replaces the content and the user's `avatar_version`
  together. Tenant transfers include both.
- `GET /account/avatar/{version}` serves only the active current account's
  current version, with `Cache-Control: private, no-store`, nosniff and
  `Cross-Origin-Resource-Policy: same-origin`. The account page and both shell
  avatar sizes use the versioned URL and show initials while loading and after
  a failure.
- Account deletion and Privacy erasure remove the image; a personal-data
  export includes it.

### Search indexes

Account search filters with `LOWER(name) LIKE ? OR LOWER(email) LIKE ?`
(`Search` in `database/repositories/user_directory.go` and
`database/repositories/member_users.go`). On PostgreSQL two migrations add
trigram (GIN, `pg_trgm`) indexes on exactly those expressions:

- landlord `20261220000400_add_access_search_indexes` (`migrate`):
  `users_name_trgm_index` on `lower(name)` and `users_email_trgm_index` on
  `lower(email)`;
- tenant `20261220000400_add_member_search_indexes` (`tenant:migrate`):
  `member_users_name_trgm_index` and `member_users_email_trgm_index`.

They are idempotent, PostgreSQL only and a no-op on SQLite. The query and the
indexes must change together: an index whose expression differs from the
query's `LOWER(...)` argument is never used. `docs/known-limitations.md`
(search indexes) covers the extension privilege and the write lock while the
indexes build.

### Pages and frontend

- Browser pages use `corehttp.Page` or `ResponseOptions{Component, Props}`
  with tygo-generated props. Login and Register use the module's `AuthLayout`
  over the core `PublicLayout`; Account and administration use the core
  `WorkspaceLayout`. Auth styles come from the shared core `auth.css`.
- Signed-in pages need a secure context (HTTPS or localhost). On a plain-HTTP
  address of another host, `AuthLayout` shows the `core.secure_context_required`
  warning on every sign-in page, and the server logs a matching warning at
  start-up when `APP_URL` is such an address.
- Root document metadata belongs to the sole Inertia root; page metadata uses
  React `Head`. No module Go views, `auth.js`, `/access-assets` path or
  provider router rebuild remains.
- Requests under `/api/` and requests that accept or send JSON get JSON,
  except explicit Inertia visits, which stay browser navigation.
- `AuthForm` keeps server fields and redirects, validation, password
  visibility, duplicate-submit protection and accessible progress. Passwords
  are cleared after submission and never enter old props; the server stays
  authoritative. Pages need JavaScript; the endpoints underneath stay ordinary
  CSRF-protected POST and JSON operations.
- Pages link to Access routes through the generated route helpers:

```tsx
import routes from '@access/routes.generated'

routes.users.show.url({ id: 5 })                           // '/admin/users/5'
routes.users.index.url({}, { query: { page: 2 } })          // '/admin/users?page=2'
routes.account_sessions.revoke.form({ id: 9 })              // { action: '/account/sessions/9/revoke', method: 'post' }
```

## Routes

All routes use `core/http.SecurityHeaders()`. The `/dashboard` workspace home
is a core route (`core.workspace.home`) that requires `core.home.view`.

### Sign-in and account

| Method | Path | Name | Permission |
| --- | --- | --- | --- |
| GET | `/login` | `access.login.show` | public |
| POST | `/login` | `access.login.store` | public, `access.login` limit |
| GET | `/login/two-factor` | `access.login_two_factor.show` | held sign-in |
| POST | `/login/two-factor` | `access.login_two_factor.store` | held sign-in, `access.two_factor` limit |
| GET | `/register` | `access.registration.create` | public; 404 when registration is off |
| POST | `/register` | `access.registration.store` | public; 404 when off, `access.register` limit |
| POST | `/logout` | `access.logout.store` | signed in |
| GET | `/account` | `access.account.show` | signed in |
| POST | `/account/password` | `access.account_password.update` | signed in; confirms the current password |
| POST | `/account/verification` | `access.account_verification.store` | signed in |
| GET | `/verify-email/{token}` | `access.account_verification.verify` | link holder |
| POST | `/account/sessions/revoke-others` | `access.account_sessions.revoke_others` | signed in |
| POST | `/account/sessions/{id}/revoke` | `access.account_sessions.revoke` | signed in, own entry |
| GET | `/account/two-factor` | `access.account_two_factor.show` | signed in |
| POST | `/account/two-factor/start` | `access.account_two_factor.start` | signed in |
| POST | `/account/two-factor/confirm` | `access.account_two_factor.confirm` | signed in |
| POST | `/account/two-factor/recovery-codes` | `access.account_two_factor.recovery_codes` | signed in |
| POST | `/account/two-factor/disable` | `access.account_two_factor.disable` | signed in |
| GET | `/account/avatar/{version}` | `access.account_avatar.show` | signed in, own image |
| POST | `/account/avatar` | `access.account_avatar.store` | signed in |
| POST | `/account/avatar/remove` | `access.account_avatar.destroy` | signed in |
| GET | `/forgot-password` | `access.password_recovery.create` | public |
| POST | `/forgot-password` | `access.password_recovery.store` | public |
| GET | `/reset-password/{token}` | `access.password_reset.edit` | link holder |
| POST | `/reset-password/{token}` | `access.password_reset.update` | link holder |
| GET | `/invitation/{token}` | `access.invitations.show` | link holder |
| POST | `/invitation/{token}` | `access.invitations.accept` | link holder |

### User administration

Every handler checks its own Gate ability on every request; hidden buttons
are presentation only. These routes negotiate JSON like the sign-in routes.

| Method | Path | Name | Permission |
| --- | --- | --- | --- |
| GET | `/admin/users` | `access.users.index` | `access.users.view` |
| GET | `/admin/users/{id}` | `access.users.show` | `access.users.view` |
| GET | `/admin/users/create` | `access.users.create` | `access.users.create` |
| GET | `/admin/users/{id}/edit` | `access.users.edit` | `access.users.update` |
| GET | `/admin/users/export` | `access.users.export` | `access.users.view` |
| POST | `/admin/users` | `access.users.store` | `access.users.create` (`access.users.invite` to invite) |
| POST | `/admin/users/{id}` | `access.users.update` | `access.users.update` |
| POST | `/admin/users/{id}/status` | `access.users.status` | `access.users.update` |
| POST | `/admin/users/{id}/password` | `access.users.password` | `access.users.update` |
| POST | `/admin/users/{id}/invitation` | `access.users.invitation` | `access.users.invite` |
| POST | `/admin/users/{id}/two-factor/reset` | `access.users.reset_two_factor` | `access.users.reset_mfa` |
| POST | `/admin/users/{id}/delete` | `access.users.destroy` | `access.users.delete` |
| GET | `/admin/users/{id}/people` | `access.users.people` | `access.users.update` + `directory.people.update` (JSON: people without an account) |
| POST | `/admin/users/{id}/person` | `access.users.person_link` | `access.users.update` + `directory.people.update` |
| POST | `/admin/users/{id}/person/create` | `access.users.person_create` | `access.users.update` + `directory.people.create` |
| POST | `/admin/users/bulk` | `access.users.bulk` | `access.users.update` |
| GET | `/admin/roles` | `access.roles.index` | `access.roles.view` |
| GET | `/admin/roles/{id}` | `access.roles.show` | `access.roles.view` |
| GET | `/admin/roles/create` | `access.roles.create` | `access.roles.create` |
| POST | `/admin/roles` | `access.roles.store` | `access.roles.create` |
| GET | `/admin/roles/{id}/edit` | `access.roles.edit` | `access.roles.update` |
| POST | `/admin/roles/{id}` | `access.roles.update` | `access.roles.update` |
| POST | `/admin/roles/{id}/delete` | `access.roles.destroy` | `access.roles.delete` |
| GET | `/admin/roles/export` | `access.roles.export` | `access.roles.view` |
| POST | `/admin/roles/bulk` | `access.roles.bulk` | `access.roles.delete` |
| GET | `/admin/permissions` | `access.permissions.index` | `access.permissions.view` |
| GET | `/admin/permissions/export` | `access.permissions.export` | `access.permissions.view` |

What the pages offer:

- **Users**: search, status and role filters, sort, page sizes, columns and
  density. The profile drawer shows status, last activity, roles and effective
  access, with **New link** and **Withdraw** for an invitation and **Send
  reset link** for an active account. The edit drawer covers details, status,
  roles and direct permissions (`#access`).
- **Create** sets roles and direct permissions and invites the account; its
  invitation link is shown once. **Save** replaces details, status and
  access. **Delete** removes the account and its grants.
- **Bulk users** takes `action` of `activate`, `deactivate` or `role:<id>` for
  `ids[]`. **Bulk roles** takes `action=delete` for `ids[]`, each checked like a
  single delete. **Delete** on a role removes the role and its assignments.
- **Roles**: search, usage, module and `permission` filters, sort and page
  sizes. The role drawer shows members and permissions; create and edit set
  the title, description and permissions.
- **Permissions**: a read-only catalogue with search, module and usage
  filters, sort and page sizes.
- **Exports** are CSV of the filtered list with formula-safe cells. Users are
  capped at 5,000 rows (`usecases.ExportLimit`). `?ids=1,2` limits any export
  to selected rows.

### JSON

These use the session cookie and CSRF token like browser forms.

| Method | Path | Name | Permission |
| --- | --- | --- | --- |
| POST | `/api/register` | `access.api_registration.store` | public; 404 when off |
| POST | `/api/login` | `access.api_login.store` | public |
| POST | `/api/login/two-factor` | `access.api_login_two_factor.store` | held sign-in |
| POST | `/api/logout` | `access.api_logout.store` | session |
| GET | `/api/me` | `access.api_account.show` | signed in |
| POST | `/api/forgot-password` | `access.api_password_recovery.store` | public |
| POST | `/api/reset-password/{token}` | `access.api_password_reset.update` | link holder |
| GET | `/api/account/external-identities` | `access.api_external_identities.index` | signed in, own links |
| DELETE | `/api/account/external-identities` | `access.api_external_identities.destroy` | signed in, own links; body `provider_id`, `subject` |
| GET | `/api/admin/users/{id}/external-identities` | `access.api_user_external_identities.index` | self or `access.users.view` |

Unlinking is self-service only and rejects support identities. An ordinary
account under required SSO cannot remove its last link. Privacy's trusted
internal export and erase are separate from these restrictions.

Example: request a reset link (the answer is the same for every address).
It starts from a fresh cookie jar, because a token taken before a sign-in or
sign-out no longer matches:

```bash
TOKEN=$(curl -s -c reset.txt -D - -o /dev/null http://localhost:3000/forgot-password \
  | awk 'tolower($1)=="x-csrf-token:" {print $2}' | tr -d '\r')
curl -s -b reset.txt -c reset.txt -H "X-CSRF-TOKEN: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"owner@example.test"}' \
  http://localhost:3000/api/forgot-password
```

## Permissions

| Name | Meaning |
| --- | --- |
| `core.home.view` | Open the workspace home (`/dashboard`); declared by Core |
| `access.dashboard.view` | Previous Home permission; the step-5 upgrade copies its existing role and direct-user grants to `core.home.view` |
| `access.users.view` | List, view and export accounts |
| `access.users.create` | Create accounts |
| `access.users.update` | Edit accounts, change status, reset passwords, bulk actions |
| `access.users.delete` | Delete accounts |
| `access.users.invite` | Invite people by email and resend invitations |
| `access.users.reset_mfa` | Reset another person's two-step verification |
| `access.roles.view` | List, view and export roles |
| `access.roles.create` | Create roles |
| `access.roles.update` | Edit roles and their permissions |
| `access.roles.delete` | Delete roles and their assignments, one or in bulk |
| `access.permissions.view` | View and export the catalogue |
| `access.permissions.create`, `.update`, `.delete` | Reserved for future catalogue tooling; grant nothing today |
| `access.security_policy.manage` | Change the two-step verification policy settings |

Core materializes installation and tenant declarations through
`modules:apply` (`authz.SyncCatalogues` → `security.catalogue`), using each
catalogue's availability filter.

## Commands

Access adds no artisan commands of its own. It registers native seeders and
uses these shared commands:

| Signature | Effect |
| --- | --- |
| `migrate` | Runs the landlord migrations |
| `tenant:migrate` | Runs the `member_*` tenant migrations |
| `db:seed` | Runs every registered seeder, Access included |
| `modules:apply` | Materializes each owner’s installation catalogue and runs module lifecycle hooks; grants nothing except explicit upgrade migrations |
| `db:seed --seeder=AccessDatabaseSeeder` | Roles → seed account, in order |
| `db:seed --seeder=AccessRoleSeeder` | Creates `administrator` and `member` and grants permissions |
| `db:seed --seeder=AccessUserSeeder` | Creates the `AUTH_SEED_*` account if missing: an installation operator with `administrator` when a module other than core provides `tenancy.tenants`, otherwise the owner of the one tenant (ADR-23 R63.1); never changes an existing name, password or role |

```bash
go run . artisan modules:apply
go run . artisan db:seed --seeder=AccessDatabaseSeeder
```

How the seeders work:

- Core's `modules:apply` validates and persists all installed modules' own
  installation declarations after migrations and before role/account seeding.
  Ordinary package upgrades materialize new rows without granting them.
- `RoleSeeder.Run` creates the generic administrator and member roles and
  grants the administrator every persisted permission. It never creates
  permission definitions. `UserSeeder.Run` creates the configured account;
  if either role is missing it runs the role prerequisite directly.
- `DatabaseSeeder.Run` calls roles → user with `facades.Seeder().CallOnce`.
  The provider registers those children first and the entry seeder last.
  Goravel's native runner handles both the full seed and targeted seeders.
- After an upgrade, grant new permissions explicitly through role management
  or the administrator role seeder. Catalogue application alone does not
  broaden existing grants.

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `AUTH_REGISTRATION_ENABLED` (`access.registration_enabled`) | `false` | Enables public registration |
| `AUTH_SEED_EMAIL` | none | Seed administrator email; skip seeding when both are empty |
| `AUTH_SEED_PASSWORD` | none | Seed administrator password; setting only one of the two is an error |
| `AUTH_SEED_NAME` | `Administrator` | Seed administrator name |
| `access.security.mfa_required` (setting) | `false` | Require two-step verification for everyone |
| `access.security.mfa_roles` (setting) | empty | Require it for holders of these role names (up to 500 characters) |

Shared keys that change Access behaviour:

| Key | Default | Effect on Access |
| --- | --- | --- |
| `SESSION_LIFETIME` | `120` | Idle limit (minutes) for the session index and pruning |
| `SESSION_SECURE` | `true` in production | Secure cookie; also turns on HSTS |
| `SESSION_HTTP_ONLY` | `true` | Keep `true` |
| `SESSION_SAME_SITE` | `lax` | Keep `lax` |
| `CACHE_STORE` | `memory` | Rate-limit store; use `redis` with more than one instance |
| `CACHE_REDIS_CONNECTION` | `default` | `database.redis` connection for the cache |
| `APP_MAINTENANCE_DRIVER` | `file` | Set to `cache` with `CACHE_STORE=redis` |
| `APP_URL` | `http://localhost` | Base of email links on the platform host |
| `APP_NAME` | `Starter` | Issuer shown in authenticator apps |
| `NOTIFY_MAIL` | `smtp` when `MAIL_HOST` is set, otherwise `log` | `smtp` sends account emails; `log` writes them to the application log |

`config.Register` also defines Goravel's `auth` configuration: the default
`user` guard (`session` driver, `orm` provider) and the `tenant` guard
(`tenant-session` driver, `tenant` provider). Native `auth` configuration and
the `AUTH_SEED_*` settings keep their framework meaning.

**Registration.** With registration off, the browser and JSON handlers answer
404 before validation and the login page does not offer sign-up.
Administrative provisioning is unchanged. With registration on, it never signs
anyone in and answers a new address and a registered one identically: the new
account receives a verification email, and the owner of a registered address
receives an email pointing to sign-in and password reset.

## Extending

### Check a permission from another module

Other modules never import Access. They declare their own catalogue through
`core/contracts/security.Declarations` and check it through Gate:

```go
// In the module's provider Register(app foundation.Application).
security.Declarations.Add(module.For(app, "reports"),
	security.Permission{
		Name: "reports.definitions.view", Label: "reports.definitions_view",
		Available: security.TenantOnly,
	},
)

// In a controller.
if facades.Gate(ctx).Denies("reports.definitions.view", nil) {
	return corehttp.ForbiddenResponse(ctx)
}
return corehttp.SuccessResponse(ctx, contractshttp.Json{"data": report})
```

- Names are `<module>.<resource>.<action>` with the first segment equal to
  the registrar's owner. Core's `security.Declarations` validator and
  Defender's `Catalogue.Sync` check the shape. Duplicate names and
  conflicting ownership are rejected. `Label` holds the translation key;
  ownership comes from `module.For(app, owner)`.
- Declare each name once. `security.TenantOnly` is the default;
  `security.InstallationOnly` makes a permission available outside a tenant;
  `security.Everywhere` includes it in both catalogues.
- Providers contribute declarations to their application's registry.
  Installation seeders use declarations whose `Available` is not
  `security.TenantOnly`; tenant catalogues use those whose `Available` is not
  `security.InstallationOnly`. `modules:apply` syncs them through
  `security.catalogue` (core's `authz.SyncCatalogues`).
- Core registers the Gate abilities; modules register none.
- Defender owns the persistence behind `security.permissions` and
  `security.catalogue`.

### Responses

Controllers reuse `core/http.SuccessResponse`, `CreatedResponse`,
`FailedResponse`, `ValidationResponse`, `UnauthorizedResponse`,
`ForbiddenResponse`, `NotFoundResponse`, `NoContentResponse` and
`ErrorResponse`. `ResponseOptions` supplies the component and props, redirect,
form namespace, safe old input and field errors. Goravel's HTTP constants set
the status and `net/http.StatusText` the default message. Browser forms keep
303 redirects and flash feedback; APIs keep HTTP error statuses and JSON.
`ErrorResponse` logs the internal error and sends only a generic public
message.

### Provider bindings

`providers/access_provider.go` defines `AccessProvider`. `Register` binds
singletons:

| Contract | Container key | Adapter |
| --- | --- | --- |
| `contracts.UserRepository` | `access.user_repository` | `repositories.NewUsers()` |
| `contracts.UserDirectory` | `access.user_directory` | Same instance as the user repository |
| `contracts.RoleRepository` | `access.role_repository` | `repositories.NewRoles()` |
| `contracts.PermissionRepository` | `access.permission_repository` | `repositories.NewPermissions()` |
| `contracts.PasswordHasher` | `access.password_hasher` | `security.Passwords`, wrapping Goravel Hash |
| `contracts.Session` | `access.session` | Stateless `security.Sessions` |
| `core/contracts.WorkspaceActors` | `workspace.actors` | `security.SupportActors` over `repositories.WorkspaceActors`; also implements `WorkspaceActorNames` (batch names of active accounts, read through `ActorNames`) and `WorkspaceActorsByEmail` (`FindEachByEmail`, read through `ActorsByEmail`) |
| `contracts.PermissionDirectory` | `access.permission_directory` | `repositories.PermissionDirectory` |
| `contracts.ExternalIdentities` | `access.external_identities` | `security.ExternalBridge` |
| `contracts.MemberAccounts` | `access.member_accounts` | Per-call member account use case |
| API permission catalogue | `access.api_permission_catalogue` | `security.NewAPIGrantCatalogue()` |
| HTTP controller | `access.controller` | Register, login, logout, current user, change password, recovery, devices, two-step verification |
| Admin controller | `access.admin_controller` | User, role and permission administration |

- The four `security.*` ports are bound by their own providers (see
  [Security ports](#security-ports)). `security.Accounts.Find` reads ID,
  name, email and status of the realm in scope in batches of 500 IDs; unknown
  IDs are omitted and password or grant columns are never selected.
- `FindEachByEmail` answers like `FindByEmail` for many addresses: it reads
  the realm's accounts in one statement per 500 addresses, selecting only
  ID, name, email and status. An address matches only the whole stored
  address, ignoring case. When several accounts match, the first by name
  then ID decides, and the address is in the answer only when that account
  is active. Comments uses it to resolve mentions.
- Singletons keep only dependencies and immutable configuration, never the
  current user, HTTP context or query builder. Each controller factory builds
  its use cases once; every request supplies its own context.
- Routes resolve controllers through `facades.Resolve[T](key)`;
  `routes/handlers.go` holds only that request-scoped dispatch.
- `Boot` registers the `tenant` guard, the Gate abilities, the named rate
  limiters and the enrolment `Before` hook, then adds the Access workspace app
  (Users, Roles, Permissions sections), its overview metrics and the "new
  account" updates feed to the core launcher. The tile opens the first section
  the actor may use; inside the workspace, the sidebar lists the permitted
  sections and the workspace switcher.
- `Register` also contributes UI routes, Help, API operations, the `access`
  translation catalogue, the `access.users` search provider, audit and
  notification types, the two policy settings, the session-pruning job and the
  lifecycle in `providers/lifecycle.go`.
- `AccessReadSourcesProvider`, `AccessDataProvider` and
  `AccessPrivacyProvider` implement `module.Integration`. Their `Integrates()`
  declarations name optional manifest requirements. `Registry.Providers` omits
  the whole provider when its registry capability is unavailable; a selected
  provider refuses boot if its actual registry binding is missing or broken.
  `AccessDataProvider` declares `access.password_hasher ^1` as a required
  capability because its callbacks consume the hasher bound by another
  provider. Custom personal-data registration calls `AccountPersonalData(app)`
  with the owning application; its account-person unlink callback resolves
  through that application and preserves typed operation errors.
- `security.catalogue`'s `Prune(ctx, module, keep, apply)` removes a
  module's permissions not in `keep` from the realm in `ctx` with every role
  and direct grant naming them, in one transaction, grants first; with
  `apply == false` it only counts. Ownership is the row's `module` column, so
  another module's permissions stay, and every tenant statement is
  constrained to the tenant in scope.
- Core lifecycle ordering, phases and seeder finalisation are described in
  [core/module](https://github.com/gorazana/core/blob/main/module/README.md).

### Route registration

Browser pages and forms go in `routes/web.go::Web()`, JSON endpoints in
`routes/api.go::Api()`. `module.go` passes both to the provider, which
registers them with `module.Routes`; `bootstrap/app.go` installs them through
`WithRouting(module.RegisterRoutes)`. Filenames register nothing on their own.
Add `routes/grpc.go::Grpc()` only when the module implements gRPC services,
and register them explicitly; there is no placeholder service.

The central `core/http/pipeline` starts sessions before CSRF. When Tenancy is
installed, its domain resolution runs first. Access's `access.password_change`
middleware runs after the session; handlers and Gate checks run after the pipeline.

### Test factories

`entities.User.Factory()` binds the module's `UserFactory`, which makes
gofakeit names and UUID addresses under the reserved `example.test` domain.
Factory users have no roles or grants. The default bcrypt password is the
test-only `password`; authentication tests should set their own
`facades.Hash().Make` result.

```go
var users []entities.User
// Builds attributes without writing records.
err := facades.Orm().Factory().Count(3).Make(&users)

var user entities.User
// Writes to the configured database: use an isolated test database.
err = facades.Orm().Factory().Create(&user, map[string]any{
	"Name":     "Account under test",
	"Password": hashedTestPassword,
})
// CreateQuietly is also supported when model events must be skipped.
```

Keep `Factory()` bindings on persistence entities, never on domain types.
Other modules own their factories in their own `database/factories`.
Production seeders never call factories.

### Help articles

The provider contributes the content items `access.invite`, `access.mfa` and
`access.profile` through `ui.Help`. English and French articles live in
`providers/help_articles`.

The invitation item points to `access.users.index` and follows that page's
`access.users.view` permission. The MFA and profile items point to
`auth.account`, available to a signed-in actor. Core checks the destination's
`pipeline.RouteRule` for the current request, including the application's Gate
hooks and current grants.

The coordinated step-5 release removes Help completion tasks and guided
steps. Modules can keep their own progress logic on their own pages.

## Testing

Use Go 1.26.11, Goravel `v1.18.0`, Node 22 and Core's native
`gorazana testbench` commands. Public Gorazana repositories use the normal Go
module proxy and do not require a GitHub token or `GOPRIVATE`.

Only when working with private forks, authenticate Git and set `GOPRIVATE` to
the private module paths (replace the example owner with your fork's owner):

```bash
gh auth setup-git --hostname github.com
export GOPRIVATE=github.com/your-private-owner/*
```

From this package directory:

```bash
go test -count=1 ./...
```

With sibling checkouts named `core`, `tenancy` and `defender`, use the
coordinated release sources. The Core checkout must declare
`DevelopmentVersion = "v0.7.0"` so its CLI accepts the companions' `^0.7`
compatibility range. Build that CLI and run from the checkouts' parent directory:

```bash
go -C ./core build -o ../gorazana ./cmd/gorazana
./gorazana testbench init --core ./core
./gorazana testbench add ./tenancy ./defender
./gorazana testbench test ./defender
./gorazana testbench serve
```

The native command runs Go vet, standalone package tests, the application feature tests
in `_testbench/`, and this package's Vitest suite. `serve` performs the production
frontend build and serves the application at `http://127.0.0.1:3000`; `/login`
is supplied by Defender. Go resolves each original checkout through an app-local
`replace`; discovery and frontend tooling use the linked package checkout.
Package `go.mod` files contain no local replacement paths.

Feature tests use temporary databases and session stores. Test-only adapters
provide optional external contracts without installing the unrelated starter
modules. The authentication, tenant isolation and transfer operations still run
against the real Defender, Tenancy and Core implementation.

The landlord-only gate initializes a second disposable app and adds only
Defender. It runs the views, authorization, administration, route URL and large
ID fixtures, covering sign-in, sessions, the account page, users, roles and permissions
without Tenancy. The administration fixture checks launcher overflow and
ordering in both configurations. Tenant feature scenarios run in the full
combined gate; they are not replaced by the landlord-only checks.

The PostgreSQL feature variants are opt-in through `SSO_TEST_POSTGRES_DSN`,
`RECOVERY_TEST_POSTGRES_DSN` and `SESSIONS_TEST_POSTGRES_DSN`, each pointing to a
disposable test database. `SESSIONS_PRUNE_MEASURE` enables the separate pruning
measurement scenario. These are additional checks beyond the default SQLite gate.
Browser specs live in `tests/e2e/`; run them from a configured consuming app.

### GitHub Actions

The workflow uses pinned Core and Tenancy commits and a two-entry matrix:
Defender alone, and Defender with Tenancy. Both run standalone package tests and
a production login smoke check; the combined entry also runs the entire native
Testbench gate. Public repositories use the standard Actions token for sibling
checkouts, with no custom token required. The private-repository credential
preflight and Git authentication setup are skipped for public repositories.

For private forks, configure the repository or organization secret
`GORAZANA_CI_TOKEN` (or `GORAZANA_READ_TOKEN`) with read access to the required
Core, Defender and Tenancy repositories. Update the checkout repository names
and `GOPRIVATE` pattern to match the private forks. Private-repository CI checks
for this credential before running its gates.

### Minor releases

Linux testbench profiles run for pushes, pull requests and manual workflow runs.
Windows verification runs only for tag pushes and manual workflow runs.

To prepare a minor release, set `module.json`'s version to the next stable
`0.N.0` version and include `[release:next-minor]` in the actual commit on
`main`. This coordinated cutover declares `v0.4.0`, following the `v0.3.0`
release baseline. After the Core 0.7 cohort gates pass, run the `ci` workflow
manually on `main` with `release_minor`
set to `true`. The default is `false`; pushes and pull requests cannot create
a release tag, even when their commit contains the marker.

The release job waits for every Linux profile and Windows verification to
succeed. It checks the approved commit message through GitHub, requires that
`main` still points to the verified commit, and reads the declared version
from that commit's `module.json`. It creates only the next stable minor tag.
Existing tags are immutable: a rerun for the same tag and commit is a no-op,
while a conflicting tag or a second minor release of the same commit fails.
A moved `main` requires a new workflow run for its current commit.

## Limitations

- Rate limits use the direct peer address. Behind a proxy all clients share
  one bucket until a verified proxy boundary is configured.
- The default memory cache gives per-process limits that reset on restart.
- When the rate-limit cache store is down, every throttled route (sign-in,
  registration, password, two-step and recovery) answers 503.
- Disabling an SSO provider checks for the last provider on a best-effort
  basis; concurrent provider administration may still leave only break-glass
  sign-in. Required SSO does not replace operational ownership of the
  break-glass password and recovery codes.
- The module key, private bindings, migration and seeder signatures and the
  permission owner retain the `access` name. Public identity contracts use
  `security.*`; upgrading those bindings does not rename existing tables or
  permissions.

<!-- starter-only -->
- Acceptance of real browser-history behaviour after logout is still tracked
  in the frontend plan under `docs/starter/`.
<!-- /starter-only -->

## See also

- [Tenancy](https://github.com/gorazana/tenancy)
- [SSO](https://github.com/elcomware/enterprise-starter/blob/d1e7d9d1d755615f44a76e916f890f6414802610/modules/identity/sso/README.md)
- [Session](https://github.com/gorazana/core/blob/main/session/README.md)
- [core/module](https://github.com/gorazana/core/blob/main/module/README.md)
- [Core resources](https://github.com/gorazana/core/blob/main/resources/README.md)
- [Known limitations](https://github.com/elcomware/enterprise-starter/blob/d1e7d9d1d755615f44a76e916f890f6414802610/docs/known-limitations.md)
- [Framework surface](https://github.com/elcomware/enterprise-starter/blob/d1e7d9d1d755615f44a76e916f890f6414802610/docs/framework-surface.md)
- [Module recipe](https://github.com/elcomware/enterprise-starter/blob/d1e7d9d1d755615f44a76e916f890f6414802610/docs/module-recipe.md)

List pagination uses the shared workspace page-size choices (10, 25, 50, 100) and remembers the account’s choice where the list supports pagination.

The register can display additional Directory-owned identity columns using its optional viewer-authorized register projection. Missing permissions or an unavailable Directory capability omit these columns. Column visibility is stored by account and table.
