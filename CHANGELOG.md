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
  `temporaryPassword`, `revealedPassword`, `signInWithTemporary`,
  `chooseOwnPasswordJSON`) and the specs moved from core's browser stubs:
  `i18n.spec.ts`, `shell.spec.ts`, `integration/{login-reload,
  organisation-identity,shell,copy-review,loading,page-parent,shell-review,
  table-page-size,no-reload}.spec.ts` (ADR-23 R59.4, R59.6).
- `contracts.APIPermissionCatalogue` and `APIPermissionCatalogueBinding`
  (key unchanged), taken over from core (ADR-24 R86).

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
- `InvitationsReady` (R59.7.5): configured delivery, or a mail log outside
  production; an empty `app.env` counts as production; a mailer that reports
  nothing no longer allows invitations. The users page offers "Invite by
  email" only then.
- The accounts read source authorises the actor in scope only
  (`readsource.InScope`, then `authz.Allows`, R59.8.4).
- `module.json`: version 0.6.0, core `^0.9.0`; `requires security.permissions ^1`.
