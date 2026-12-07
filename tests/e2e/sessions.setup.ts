import { test as setup } from '@playwright/test'
import { sessionFile, type Realm } from '@tests/e2e/fixtures'
// Published at modules/access/tests/e2e/ in the application (ADR-23 R59.6).
import { moduleDirectories } from '../../../../scripts/module-discovery.mjs'
import { signIn } from './signin'

// Defender's browser sessions (playwright.config.ts setup project
// `sessions`): each realm signs in once per run through the real sign-in
// form, and its storage state is written to sessionFile(realm) for every
// other project. testing/browsertest seeded LANDLORD and accepted the tenant
// owner's invitation, both with PASSWORD (./identities).
const realms: Realm[] = ['landlord']
if ('tenancy' in moduleDirectories()) realms.push('tenant')

for (const realm of realms) {
  setup(`sign in ${realm}`, async ({ page }) => {
    await signIn(page, realm)
    await page.context().storageState({ path: sessionFile(realm) })
  })
}
