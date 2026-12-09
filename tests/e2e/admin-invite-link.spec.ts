import { test, expect, visit, unique, TENANT_URL } from '@tests/e2e/fixtures'
import { PASSWORD } from './identities'

// ADR-23 R62.4, R62.7: an administrator creates an account; its invitation
// link is shown once and can be copied; the person accepts it in their own
// browser and chooses their own password; afterwards no link or invitation
// is shown.
test('a new account is invited through a link shown once', async ({ tenant, anonymous }) => {
  const email = `${unique('invited')}@example.test`
  await visit(tenant, '/admin/users/create')
  await tenant.getByLabel('Full name', { exact: true }).fill('Invited Person')
  await tenant.getByLabel('Email address', { exact: true }).fill(email)
  await tenant.getByRole('button', { name: 'Create user' }).click()

  const reveal = tenant.getByRole('region', { name: 'Invitation link — shown once' })
  await expect(reveal).toBeVisible()
  await expect(reveal).toContainText(email)
  const link = ((await reveal.locator('[data-one-time-secret]').textContent()) ?? '').trim()
  expect(link).toMatch(/\/invitation\/[A-Za-z0-9_-]{40,}$/)
  await expect(reveal.getByRole('button', { name: /^Copy/ })).toBeVisible()
  // The pending list names the invitation, never its link.
  const pending = tenant.getByRole('region', { name: 'Pending invitations' })
  await expect(pending).toContainText(email)
  await expect(pending).not.toContainText(new URL(link).pathname)

  // The person accepts in a fresh browser and chooses their own password.
  const person = await anonymous.newPage()
  await person.goto(`${TENANT_URL}${new URL(link).pathname}`)
  await person.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await person.getByLabel('Confirm password', { exact: true }).fill(PASSWORD)
  await person.getByRole('button', { name: 'Create my account' }).click()
  await person.waitForURL((url) => url.pathname !== new URL(link).pathname)

  // The link is gone: shown once, no longer pending, and used up.
  await visit(tenant, '/admin/users')
  await expect(tenant.getByRole('region', { name: 'Invitation link — shown once' })).toHaveCount(0)
  await expect(tenant.getByRole('region', { name: 'Pending invitations' }).getByText(email)).toHaveCount(0)
  const again = await anonymous.newPage()
  await again.goto(`${TENANT_URL}${new URL(link).pathname}`)
  await expect(again.getByText('This invitation is invalid or has expired.')).toBeVisible()
})
