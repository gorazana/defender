import { test, expect, visit, fetchIn } from '@tests/e2e/fixtures'

// Deterministic 2x2 synthetic PNG, no customer or product artwork.
const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEklEQVR4nGNwaNjg0LCBAUIBACaOBcHicWh2AAAAAElFTkSuQmCC', 'base64')

for (const realm of ['landlord', 'tenant'] as const) {
  test(`${realm}: uploads and removes a private account avatar through the realm controller`, async ({ landlord, tenant }) => {
    const page = realm === 'landlord' ? landlord : tenant
    const other = realm === 'landlord' ? tenant : landlord
    await visit(page, '/account#profile')
    await page.getByLabel('Profile image', { exact: true }).setInputFiles({ name: 'synthetic.png', mimeType: 'image/png', buffer: image })
    await page.getByRole('button', { name: 'Upload image', exact: true }).click()
    const avatar = page.locator('main .ui-avatar img').first()
    try {
      await expect(avatar).toBeVisible()
      await expect(avatar).toHaveAttribute('src', /^\/account\/avatar\//)
      await expect.poll(() => avatar.evaluate((node) => (node as HTMLImageElement).naturalWidth)).toBe(2)
      const path = await avatar.getAttribute('src')
      expect(path).toBeTruthy()
      const delivered = await page.evaluate(async (path) => {
        const response = await fetch(path!)
        return { status: response.status, type: response.headers.get('content-type'), cache: response.headers.get('cache-control') }
      }, path)
      expect(delivered.status).toBe(200)
      expect(delivered.type).toContain('image/png')
      expect(delivered.cache).toContain('no-store')
      // The same route/version cannot retrieve this image from another realm.
      await visit(other, '/dashboard')
      expect((await fetchIn(other, path!, { headers: { Accept: 'application/json' } }, true)).status).toBe(404)
    } finally {
      const remove = page.getByRole('button', { name: 'Remove image', exact: true })
      if (await remove.count()) await remove.click()
    }
    await expect(page.locator('main .ui-avatar img')).toHaveCount(0)
    await expect(page.locator('main .ui-avatar').first()).not.toHaveText('')
  })
}
