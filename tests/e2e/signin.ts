import type { Page } from '@playwright/test'
import { expect, expectNoOverflow, csrfToken, fetchIn, afterSignIn, LANDLORD_URL, OWNER, TENANT_URL, type Realm } from '@tests/e2e/fixtures'
import { LANDLORD, PASSWORD } from './identities'

// Defender's sign-in and password helpers, moved from core's browser
// fixtures with the specs that drive Defender's pages (ADR-23 R59.6).

export { LANDLORD, PASSWORD }

// One sign-in may wait for the first response of a freshly built server
// (cold assets, bcrypt, session start), well beyond Playwright's 5 s
// assertion default.
const SIGN_IN_TIMEOUT = 30_000

/** Signs realm's fixture account in through the real form and lands on the dashboard. */
export async function signIn(page: Page, realm: Realm) {
  const origin = realm === 'tenant' ? TENANT_URL : LANDLORD_URL
  const who = realm === 'tenant' ? OWNER : LANDLORD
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

/** PWD-01: the temporary password a JSON owner/user creation or reset returned. */
export function temporaryPassword(body: string): string {
  const value = (JSON.parse(body) as { temporary_password?: string }).temporary_password ?? ''
  expect(value, 'a generated temporary password').toMatch(/^\S{16}$/)
  return value
}

/** PWD-01: the one-time password shown on the page after a browser create or reset. */
export async function revealedPassword(page: Page): Promise<string> {
  const reveal = page.getByRole('region', { name: 'Temporary password — shown once' })
  await expect(reveal).toBeVisible()
  const value = (await reveal.locator('[data-one-time-secret]').textContent())?.trim() ?? ''
  expect(value, 'a generated temporary password').toMatch(/^\S{16}$/)
  return value
}

/**
 * PWD-01: signs in through the real form with a temporary password and
 * replaces it on the forced "Choose a new password" page, landing on the
 * workspace. `origin` is the realm's host (a tenant host for tenant accounts).
 */
export async function signInWithTemporary(page: Page, origin: string, email: string, temporary: string, chosen = PASSWORD) {
  await page.goto(`${origin}/login`)
  await page.getByLabel('Email address', { exact: true }).fill(email)
  await page.getByLabel('Password', { exact: true }).fill(temporary)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.waitForURL(`${origin}/password/change`, { timeout: SIGN_IN_TIMEOUT })
  await expect(page.getByRole('heading', { name: 'Choose a new password', exact: true })).toBeVisible()
  await expectNoOverflow(page, `${origin}/password/change`)
  await page.getByLabel('New password', { exact: true }).fill(chosen)
  await page.getByLabel('Confirm password', { exact: true }).fill(chosen)
  await page.getByRole('button', { name: 'Save new password', exact: true }).click()
  await page.waitForURL((url) => url.pathname !== '/password/change', { timeout: SIGN_IN_TIMEOUT })
  await expect(page.locator('main').first()).toBeVisible()
}

/** PWD-01: the same forced change through the JSON session API (no page). */
export async function chooseOwnPasswordJSON(page: Page, chosen = PASSWORD) {
  const token = await csrfToken(page)
  const changed = await fetchIn(page, '/password/change', {
    method: 'POST',
    headers: { Accept: 'application/json', 'X-CSRF-TOKEN': token, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password: chosen, password_confirmation: chosen }).toString(),
  })
  expect(changed.status, `forced password change: ${changed.body.slice(0, 300)}`).toBe(200)
}
