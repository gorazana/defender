import { test as setup } from '@playwright/test'
import { LANDLORD_URL, OWNER, sessionFile, TENANT_URL, type Realm } from '@tests/e2e/fixtures'
import { landlordAccount } from './realms'
import { signIn } from './signin'

// Defender's browser sessions (playwright.config.ts setup project
// `sessions`): each realm signs in once per run through the real sign-in
// form, and its storage state is written to sessionFile(realm) for every
// other project. testing/browsertest seeded the accounts with PASSWORD
// (./identities).
//
// The realms are fixed when this file loads (ADR-23 R63.1, ./realms): with a
// module providing tenancy.tenants, LANDLORD signs in on LANDLORD_URL and
// OWNER on TENANT_URL. Without one (Defender alone), both hosts reach the
// one tenant and OWNER, its owner, signs in on each.
const sessions: { realm: Realm; origin: string; who: { email: string } }[] = [
  { realm: 'landlord', origin: LANDLORD_URL, who: landlordAccount() },
  { realm: 'tenant', origin: TENANT_URL, who: OWNER },
]

for (const { realm, origin, who } of sessions) {
  setup(`sign in ${realm}`, async ({ page }) => {
    await signIn(page, realm, { origin, who })
    await page.context().storageState({ path: sessionFile(realm) })
  })
}
