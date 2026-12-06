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
  `tests/e2e/sessions.setup.ts` and the sign-in specs moved from core's
  browser stubs (`i18n.spec.ts`, `integration/login-reload.spec.ts`)
  (ADR-23 R59.4, R59.6).

### Breaking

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
- Identity id ranges are gone: a support session is recognised by its active
  support session, an API identity by its bearer request (`scope.Actor.Kind`).
- `module.json`: version 0.6.0, core `^0.9.0`; `requires security.permissions ^1`.
