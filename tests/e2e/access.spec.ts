import { test, expect, visit, fetchIn, expectNoOverflow, LANDLORD_URL, OWNER, TENANT_URL } from '@tests/e2e/fixtures'
import { landlordAccount } from './realms'

// Sign-in itself runs through the real form once per project and realm in
// the `sessions` fixture (with the same console/CSP/overflow guards); these
// checks use the resulting sessions.

test('tenant owner reaches the dashboard and the launcher lists module apps', async ({ tenant, colorScheme }) => {
  await visit(tenant, '/dashboard', /^Home/)
  // The shell follows the emulated colour scheme of this project.
  await expect(tenant.locator('html')).toHaveAttribute('data-ui-theme', 'system')
  expect(await tenant.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches)).toBe(colorScheme === 'dark')
  await expect(tenant.locator('.ui-ws-user > summary', { hasText: OWNER.name })).toBeVisible()
  const main = await visit(tenant, '/apps', /^All apps/)
  for (const app of ['Notifications', 'Messages', 'Directory', 'Calendar', 'Sites', 'Files', 'Workflow', 'Reports', 'Settings', 'Billing', 'Licensing', 'Data', 'Privacy']) {
    await expect(main.getByRole('link', { name: app, exact: true }), app).toBeVisible()
  }
})

test('landlord operator reaches the platform dashboard and launcher', async ({ landlord }) => {
  await visit(landlord, '/dashboard', /^Home/)
  // Defender alone: the landlord host reaches the one tenant, whose owner signed in (ADR-23 R63.1).
  await expect(landlord.locator('.ui-ws-user > summary', { hasText: landlordAccount().name })).toBeVisible()
  const main = await visit(landlord, '/apps', /^All apps/)
  await expect(main.getByRole('link').first()).toBeVisible()
})

test('a tenant session is not a landlord session and the reverse', async ({ tenant, landlord }) => {
  // Each host keeps its own session: the tenant host asks the operator to sign in.
  await landlord.goto(`${TENANT_URL}/dashboard`)
  await expect(landlord).toHaveURL(`${TENANT_URL}/login`)
  await expect(landlord.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  // Platform administration does not exist on a tenant host (fetched, so the
  // expected 404 is not reported as a console error).
  await visit(tenant, '/dashboard')
  expect((await fetchIn(tenant, '/admin/tenants', { headers: { Accept: 'text/html' } }, true)).status).toBe(404)
})

test('sign-in names the host tenant, stacks the brand band on phones and follows the colour scheme', async ({ anonymous, colorScheme, viewport }) => {
  const page = await anonymous.newPage()
  await page.goto(`${TENANT_URL}/login`)
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  const brand = page.locator('.ui-auth-brand')
  await expect(brand).toHaveAttribute('data-tenant', '')
  await expect(brand.locator('.ui-auth-wordmark')).toHaveText('Acme Example')
  await expect(brand.locator('.ui-auth-eyebrow')).toHaveText('Sign in to Acme Example')
  // The branded frame follows the system scheme: dark surfaces in dark mode.
  await expect(page.locator('html')).toHaveAttribute('data-ui-theme', 'system')
  const surface = await page.locator('.ui-auth-workspace').evaluate((el) => getComputedStyle(el).backgroundColor)
  expect(surface === 'rgb(255, 255, 255)').toBe(colorScheme !== 'dark')
  const panel = (await brand.boundingBox())!
  const form = (await page.locator('.ui-auth-form').boundingBox())!
  if ((viewport?.width ?? 1366) < 900) {
    // Phones: a compact band above the form, without the artwork.
    expect(panel.y + panel.height).toBeLessThanOrEqual(form.y)
    await expect(brand.locator('.ui-auth-art')).toBeHidden()
  } else {
    expect(panel.x + panel.width).toBeLessThanOrEqual(form.x)
    await expect(brand.locator('.ui-auth-art')).toBeVisible()
  }
  await expectNoOverflow(page, 'tenant /login')
  // The central host names the product, not a tenant.
  await page.goto(`${LANDLORD_URL}/login`)
  await expect(page.locator('.ui-auth-brand')).not.toHaveAttribute('data-tenant', '')
  await expect(page.locator('.ui-auth-wordmark')).not.toHaveText('Acme Example')
})
