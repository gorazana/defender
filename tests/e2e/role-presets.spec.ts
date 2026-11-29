import { test, expect, visit, unique } from '@tests/e2e/fixtures'

test('Access: create independent editable roles from one preset', async ({ tenant }) => {
  const presetKey = 'records_officer'
  const viewPermission = 'directory.people.view'
  const removePermission = 'directory.people.delete'
  const roleNames = [unique('Records desk A'), unique('Records desk B')]
  for (const title of roleNames) {
    await visit(tenant, '/admin/roles/create')
    const form = tenant.locator('#role-form')
    const preset = form.getByRole('combobox', { name: 'Start from a preset' })
    await expect(preset.locator('option[value="records_officer"]')).toHaveCount(1)
    const titleFromPreset = await preset.locator('option[value="records_officer"]').textContent()
    await preset.selectOption(presetKey)
    await expect(form.locator('#name')).toHaveValue(presetKey)
    await expect(form.locator('#display_name')).toHaveValue(titleFromPreset ?? '')
    await expect(form.locator('input[name="permissions[]"]:checked').first()).toBeAttached()

    const search = form.getByRole('searchbox', { name: 'Find a permission', exact: true })
    await search.fill(viewPermission)
    const view = form.locator('label[data-permission-id]').filter({ has: tenant.locator('code', { hasText: /^directory\.people\.view$/ }) })
    await expect(view.getByRole('checkbox')).toBeChecked()

    await search.fill(removePermission)
    const remove = form.locator('label[data-permission-id]').filter({ has: tenant.locator('code', { hasText: /^directory\.people\.delete$/ }) })
    await expect(remove.getByRole('checkbox')).toBeChecked()
    await remove.getByRole('checkbox').uncheck()

    const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/_+$/, '')
    await form.locator('#name').fill(slug)
    await form.locator('#display_name').fill(title)
    await tenant.getByRole('button', { name: 'Create role', exact: true }).click()
    await expect(tenant).toHaveURL(/\/admin\/roles(?:\?.*)?$/)
    await visit(tenant, '/admin/roles')
    await expect(tenant.getByText(title, { exact: true })).toBeVisible()
    const row = tenant.getByRole('row').filter({ hasText: title })
    await expect(row).toHaveCount(1)
    await row.getByRole('link').filter({ hasText: title }).click()
    await tenant.getByRole('button', { name: 'Expand all', exact: true }).click()
    await expect(tenant.locator('code').filter({ hasText: /^directory\.people\.view$/ })).toBeVisible()
    await expect(tenant.locator('code').filter({ hasText: /^directory\.people\.delete$/ })).toHaveCount(0)
  }
  await visit(tenant, '/admin/roles')
  for (const title of roleNames) await expect(tenant.getByText(title, { exact: true })).toBeVisible()
})
