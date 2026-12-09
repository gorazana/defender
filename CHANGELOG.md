# Changelog

## v0.6.0 (unreleased; core ^0.9.0, ADR-23 steps 14 and 15)

### Added

- The four security ports of `core/contracts/security`, each bound by its own
  provider that binds nothing else (ADR-21, ADR-23 R39, R49):
  `providers.IdentityProvider` (`security.identity`, `security.Identity`),
  `providers.PermissionsProvider` (`security.permissions`,
  `security.Permissions`, whole-tenant grants, R44),
  `providers.CatalogueProvider` (`security.catalogue`,
  `repositories.Catalogue`, R42) and `providers.AccountsProvider`
  (`security.accounts`, `security.Accounts`, R43, R59.2).
- `repositories.Catalogue` holds the permission SQL that left core's `authz`:
  `Sync` (owner check, label upsert; a tenant's owner role receives every
  permission it adds) and `Prune` (grants first, 500 ids per statement,
  `permission_role`, `permission_user`, then the rows; `apply == false` only
  counts), in the installation tables for tenant 0 and the tenant's member
  tables otherwise.
- `security.Accounts.Invite`: members (no permission, or exactly the granted
  catalogue permissions) and tenant owners, invited by Defender's own
  invitation email; `errs.Unsupported` for every invitation when no mailer can
  send them.
- The core contract suites `Identity`, `Permissions`, `Catalogue` and
  `Accounts` (with and without invitations) run in `security`'s tests on real
  SQL (`internal/storetest`).
- `contracts`: `MemberAccounts`, `MemberInvite`…, `AccountPersonLinks`
  (`directory.account_links`), `ExternalIdentities`, `SignInOptions`,
  `PermissionDirectory`, `AutoAccount…`, `InviteAutomatically`,
  `NormaliseRoleKeys`, `ParseRoleKeys` and their errors, taken over from
  `core/contracts`; `AccountPermissions`, Defender's internal account checker
  port.
- `support/qr`, taken over from core.
- `testing/accounttest` (`Owner`, `Accept`, `SignIn`, `ResetPassword`) and
  `testing/browsertest` (`Configure`, `Seed`); `tests/e2e/identities.ts`,
  `tests/e2e/sessions.setup.ts` (the Playwright `sessions` setup project,
  one sign-in per realm per run), `tests/e2e/signin.ts` (`signIn`,
  `issuedLink`, `revealedLink`, `redeemLink`), `tests/e2e/realms.ts` and the
  specs moved from core's browser stubs:
  `i18n.spec.ts`, `shell.spec.ts`, `integration/{login-reload,
  organisation-identity,shell,copy-review,loading,page-parent,shell-review,
  table-page-size,no-reload}.spec.ts` (ADR-23 R59.4, R59.6).
- `contracts.APIPermissionCatalogue` and `APIPermissionCatalogueBinding`
  (key unchanged), taken over from core (ADR-24 R86).
- One-time account links (ADR-23 R62): `security.Accounts.Pending` and
  `Link` (issue or revoke an invitation or reset link; hash-only storage, a
  link is returned once); `Account.Owner`; `usecases.Recovery.IssueReset`
  with `MailOnly` (Forgot password?) and `ShowAndMail` (administrators);
  the users page lists pending invitations with **New link** and
  **Withdraw** and offers **Send reset link** / **Cancel reset link**; the
  issued link is shown once (`props.LinkReveal`, `http/controllers/link_reveal.go`).
  New permission `access.users.reset_password`; audit events
  `access.link.issued`, `access.link.revoked`, `access.link.redeemed`
  (never a token or URL). Browser specs `admin-invite-link.spec.ts` and
  `admin-reset-link.spec.ts`.
- Without a tenancy provider (Defender alone) the first-account command
  creates the owner of the one tenant (ADR-23 R63.1); `browsertest.Seed`
  and `sessions.setup.ts` follow (OWNER signs in on both hosts).
  `Catalogue.Prune` refuses a permission an installed module declares
  (`errs.Conflict` `access.catalogue.declared`, R63.2).

### Breaking

- Step 15 (ADR-23 R45, R47, R60): tenant repositories open the store through
  core's `database.Scoped`; scoped entities embed `database.Owned`
  (`TenantID` is `scope.TenantID`, so the `mappers` take a `scope.TenantID`).
  `usecases.SessionPruner.Tenants` is a `tenancy.Tenants` (walks `After`,
  enters with `Enter`). The manifest's optional `tenancy.database` and
  `tenancy.operations` are now `tenancy.stores` and `tenancy.tenants`;
  `tenancy.urls` is read through Defender's own consumer interface.
  `internal/storetest.Install` places every tenant on the test file through
  the `tenancy.stores` fake.
- Removed `security.current_identity`, `security.permission_checker`,
  `security.tenant_accounts`, `security.tenant_permissions` and
  `security.landlord_accounts`, with `security.SupportChecker`,
  `security.TenantAccounts` (`ProvisionOwner`, `ResetOwnerPassword`, `Owner`,
  `InviteOwner`), `security.LandlordAccounts`, `documents.MemberPermissions`,
  `usecases.OwnerInvitations` and the `facades` package. Use the four
  `security.*` ports. No password crosses a port: owners are invited and
  recover access through the normal password reset.
- Removed the `gates` package: core defines the Gate abilities
  (`authz.Register`).
- Identity id ranges are gone: an API identity is recognised by its bearer
  request (`scope.Actor.Kind`). A support session is recognised by the
  `support.session` value the Support module stores (ADR-23 R59.7.3) and its
  actor is `{Support, operator installation id, OnBehalfOf: 0}` (R59.7.2),
  with only the session's grants; a request naming an unknown, expired or
  other tenant's session is unauthenticated and never falls through to the
  member guard. Controllers treat a support actor as no account.
- An invited or deactivated account holds no permission (R59.7.1); the
  ports deny System (R59.7.4).
- `Catalogue.Sync` refuses a permission whose `Available` excludes the realm
  in scope (`errs.Invalid`, field `available`, R59.8.3).
- `InvitationsReady` is renamed `MailReady` (R59.7.5, R62.2): configured
  delivery, or a mail log outside production; an empty `app.env` counts as
  production. It decides only whether a link is also emailed:
  `Accounts.Invite` returns its link (`security.Link`) either way and is never
  `Unsupported` for want of mail.
- `security.Accounts.Invite` returns `security.Link` (was the account id).
  `Invite` and `Link` answer `errs.Unavailable` `access.link.no_address`,
  writing nothing, when the realm's host cannot be resolved.
- Temporary passwords and forced password change (PWD-01) are removed
  (ADR-23 R62.6): `domain.GenerateTemporaryPassword`, `ManageUsers.Random`,
  `ManageUsers.ResetPassword` (now `ResetLink`), `UserInput.Invite` (every
  account is invited), `/password/change` and `/api/password/change`,
  `RequiredPassword.tsx`, `props.OneTimeReveal`, the JSON field
  `temporary_password` and `UserDirectory.PasswordChangeRequired`.
  **Accounts still flagged `password_change_required` cannot sign in with
  the password an administrator once saw**: migrations
  `20261208000000_drop_access_password_change_required` and
  `20261208000100_drop_member_password_change_required` replace it with the
  hash of a discarded secret, end their sessions and drop the column. Send
  those people a reset link.
- `access.users.update` no longer covers password resets: migrations
  `20261208000200_grant_access_reset_password` and
  `20261208000300_grant_member_reset_password` grant the new
  `access.users.reset_password` to every role and account holding
  `access.users.update`. `access.users.invite` is relabelled "See, renew and
  withdraw invitation links".
- Reset links last 24 hours (were 1 hour), for both entry points.
- `contracts.AccountTokens` gains `Revoke` and `Pending`;
  `UserDirectory.UpdatePassword` loses its `changeRequired` argument.
- A Defender-alone application's administrator is the owner of tenant
  `core.tenant.id`, not an installation operator (ADR-23 R63.1).
- The accounts read source authorises the actor in scope only
  (`readsource.InScope`, then `authz.Allows`, R59.8.4).
- `module.json`: version 0.6.0, core `^0.9.0`; `requires security.permissions ^1`.
