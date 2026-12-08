import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test as setup } from '@playwright/test'
import { LANDLORD_URL, OWNER, sessionFile, TENANT_URL, type Realm } from '@tests/e2e/fixtures'
// Published at modules/access/tests/e2e/ in the application (ADR-23 R59.6).
import { moduleDirectories, projectRoot } from '../../../../scripts/module-discovery.mjs'
import { LANDLORD, signIn } from './signin'

// Defender's browser sessions (playwright.config.ts setup project
// `sessions`): each realm signs in once per run through the real sign-in
// form, and its storage state is written to sessionFile(realm) for every
// other project. testing/browsertest seeded the accounts with PASSWORD
// (./identities).
//
// The realms are fixed when this file loads (ADR-23 R63.1): a module
// "serves the installation realm" when its module.json provides
// tenancy.tenants, mirroring the Go rule. With one, LANDLORD signs in on
// LANDLORD_URL and OWNER on TENANT_URL. Without one (Defender alone), both
// hosts reach the one tenant and OWNER, its owner, signs in on each.
function servesInstallationRealm(): boolean {
  return Object.values(moduleDirectories()).some((directory) => {
    const manifest = join(projectRoot, directory as string, 'module.json')
    if (!existsSync(manifest)) return false
    const provides = (JSON.parse(readFileSync(manifest, 'utf8')) as { provides?: { capability?: string }[] }).provides ?? []
    return provides.some((entry) => entry.capability === 'tenancy.tenants')
  })
}

const sessions: { realm: Realm; origin: string; who: { email: string } }[] = servesInstallationRealm()
  ? [
      { realm: 'landlord', origin: LANDLORD_URL, who: LANDLORD },
      { realm: 'tenant', origin: TENANT_URL, who: OWNER },
    ]
  : [
      { realm: 'landlord', origin: LANDLORD_URL, who: OWNER },
      { realm: 'tenant', origin: TENANT_URL, who: OWNER },
    ]

for (const { realm, origin, who } of sessions) {
  setup(`sign in ${realm}`, async ({ page }) => {
    await signIn(page, realm, { origin, who })
    await page.context().storageState({ path: sessionFile(realm) })
  })
}
