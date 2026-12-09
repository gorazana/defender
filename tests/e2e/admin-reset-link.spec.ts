import type { Page } from '@playwright/test'
import { test, expect, visit, unique, TENANT_URL } from '@tests/e2e/fixtures'
import { PASSWORD } from './identities'

// ADR-23 R62.4, R62.7: an administrator sends a reset link, shown once. The
// person chooses their own password with it, and every session they held
// before ends. The administrator never sees or chooses a password.

/** The one-time link of the revealed region named title. */
async function revealed(page: Page, title: string): Promise<string> {
  const reveal = page.getByRole('region', { name: title })
  await expect(reveal).toBeVisible()
  const link = ((await reveal.locator('[data-one-time-secret]').textContent()) ?? '').trim()
  expect(link).toMatch(/\/(invitation|reset-password)\/[A-Za-z0-9_-]{40,}$/)
  return new URL(link).pathname
}

test('a reset link lets the person choose a password and signs out their sessions', async ({ tenant, anonymous }) => {
  const email = `${unique('reset')}@example.test`
  await visit(tenant, '/admin/users/create')
  await tenant.getByLabel('Full name', { exact: true }).fill('Reset Person')
  await tenant.getByLabel('Email address', { exact: true }).fill(email)
  await tenant.getByRole('button', { name: 'Create user' }).click()
  const invitation = await revealed(tenant, 'Invitation link — shown once')

  // The person accepts; this browser stays signed in.
  const person = await anonymous.newPage()
  await person.goto(`${TENANT_URL}${invitation}`)
  await person.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await person.getByLabel('Confirm password', { exact: true }).fill(PASSWORD)
  await person.getByRole('button', { name: 'Create my account' }).click()
  await person.waitForURL((url) => url.pathname !== invitation)
  await person.goto(`${TENANT_URL}/account`)
  await expect(person).toHaveURL(`${TENANT_URL}/account`)

  // The administrator sends a reset link from the account's drawer.
  await visit(tenant, `/admin/users?q=${encodeURIComponent(email)}`)
  await tenant.getByRole('link', { name: /Reset Person/ }).first().click()
  await tenant.getByRole('button', { name: 'Send reset link' }).click()
  const dialog = tenant.getByRole('dialog', { name: 'Send reset link' })
  await dialog.getByRole('button', { name: 'Send reset link' }).click()
  const reset = await revealed(tenant, 'Password reset link — shown once')

  // Issuing the link signs nobody out; completing it does.
  await person.goto(`${TENANT_URL}/account`)
  await expect(person).toHaveURL(`${TENANT_URL}/account`)
  const other = await anonymous.newPage()
  await other.goto(`${TENANT_URL}${reset}`)
  const chosen = `${PASSWORD}-new`
  await other.getByLabel('New password', { exact: true }).fill(chosen)
  await other.getByLabel('Confirm password', { exact: true }).fill(chosen)
  await other.getByRole('button', { name: 'Save new password' }).click()
  await other.waitForURL(`${TENANT_URL}/login`)
  await person.goto(`${TENANT_URL}/account`)
  await expect(person).toHaveURL(`${TENANT_URL}/login`)
})
