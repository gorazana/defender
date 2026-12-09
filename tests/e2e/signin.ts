import type { Page } from '@playwright/test'
import { expect, expectNoOverflow, afterSignIn, LANDLORD_URL, OWNER, TENANT_URL, type Realm } from '@tests/e2e/fixtures'
import { LANDLORD, PASSWORD } from './identities'

// Defender's sign-in and password helpers, moved from core's browser
// fixtures with the specs that drive Defender's pages (ADR-23 R59.6).

export { LANDLORD, PASSWORD }

// One sign-in may wait for the first response of a freshly built server
// (cold assets, bcrypt, session start), well beyond Playwright's 5 s
// assertion default.
const SIGN_IN_TIMEOUT = 30_000

/** Who signs in on which host: the setup decides (ADR-23 R63.1). */
export type SignInAs = { origin: string; who: { email: string } }

/**
 * Signs an account in through the real form and lands on the dashboard. By
 * default the realm's fixture account (LANDLORD on LANDLORD_URL, OWNER on
 * TENANT_URL); `as` names another account or host, as sessions.setup.ts does
 * for Defender alone, where OWNER signs in on both hosts.
 */
export async function signIn(page: Page, realm: Realm, as?: SignInAs) {
  const origin = as?.origin ?? (realm === 'tenant' ? TENANT_URL : LANDLORD_URL)
  const who = as?.who ?? (realm === 'tenant' ? OWNER : LANDLORD)
  await page.goto(`${origin}/login`)
  await expectNoOverflow(page, `${realm} /login`)
  await page.getByLabel('Email address', { exact: true }).fill(who.email)
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  // Wait for the sign-in request itself, then for the navigation it causes,
  // so a slow first response is not mistaken for a failed sign-in and a
  // refused one (429: more than five sign-ins a minute) is reported as such.
  const [answer] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/login', { timeout: SIGN_IN_TIMEOUT }),
    page.getByRole('button', { name: 'Sign in', exact: true }).click(),
  ])
  expect(answer.status(), `${realm} sign-in answer`).toBeLessThan(400)
  await page.waitForURL(`${origin}/dashboard`, { timeout: SIGN_IN_TIMEOUT })
  await afterSignIn(page)
}

/** The one-time link a JSON user creation, new link or reset link returned (ADR-23 R62.1). */
export function issuedLink(body: string): string {
  const url = (JSON.parse(body) as { link?: { url?: string } }).link?.url ?? ''
  expect(url, 'a one-time account link').toMatch(/\/(invitation|reset-password)\/[A-Za-z0-9_-]+$/)
  return url
}

/** The one-time link shown on the users page after a browser create, new link or reset link. */
export async function revealedLink(page: Page): Promise<string> {
  const reveal = page.getByRole('region', { name: /link — shown once$/ })
  await expect(reveal).toBeVisible()
  const value = (await reveal.locator('[data-one-time-secret]').textContent())?.trim() ?? ''
  expect(value, 'a one-time account link').toMatch(/\/(invitation|reset-password)\/[A-Za-z0-9_-]+$/)
  return value
}

/** Redeems an invitation or reset link in page, choosing `chosen` as the person's own password. */
export async function redeemLink(page: Page, url: string, chosen = PASSWORD) {
  await page.goto(url)
  await page.getByLabel(/^(New password|Password)$/).first().fill(chosen)
  await page.getByLabel('Confirm password', { exact: true }).fill(chosen)
  await page.getByRole('button', { name: /^(Create my account|Save new password)$/ }).click()
  await page.waitForURL((u) => u.pathname === '/login' || u.pathname === '/dashboard', { timeout: SIGN_IN_TIMEOUT })
}
