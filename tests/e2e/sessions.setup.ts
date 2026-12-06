import { test as setup, expect } from '@playwright/test'
import { LANDLORD_URL, OWNER, TENANT_URL, afterSignIn, sessionFile } from '@tests/e2e/fixtures'
// Published at modules/access/tests/e2e/ in the application (ADR-23 R59.6).
import { moduleDirectories } from '../../../../scripts/module-discovery.mjs'
import { LANDLORD, PASSWORD } from './identities'

// Defender's browser sessions: each realm signs in once per run, through the
// real sign-in form, and the session is stored for every project
// (sessionFile). testing/browsertest seeded LANDLORD and accepted the
// tenant owner's invitation, both with PASSWORD.
const realms = [{ realm: 'landlord' as const, origin: LANDLORD_URL, who: LANDLORD }]
if ('tenancy' in moduleDirectories()) realms.push({ realm: 'tenant' as never, origin: TENANT_URL, who: OWNER })

for (const { realm, origin, who } of realms) {
  setup(`sign in ${realm}`, async ({ page }) => {
    await page.goto(`${origin}/login`)
    await page.getByLabel('Email').fill(who.email)
    await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page).not.toHaveURL(/\/login$/)
    await afterSignIn(page)
    await page.context().storageState({ path: sessionFile(realm) })
  })
}
