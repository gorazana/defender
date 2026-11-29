import React, { useState } from 'react'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ConfirmProvider } from '@core/components/ConfirmDialog'
import { RoleDrawer } from './RoleDrawer'
import type { RoleDrawer as RoleDrawerType } from '../types/generated'

const submitted = vi.hoisted(() => [] as { url: string; data: Record<string, unknown> }[])
const flashed = vi.hoisted(() => ({
  old: {} as Record<string, unknown>,
  errors: {} as Record<string, string>,
}))

// Keep the real drawer, form hook and fields; capture only the Inertia boundary.
vi.mock('@inertiajs/react', () => ({
  usePage: () => ({ props: { csrf_token: 'test-csrf-token', errors: flashed.errors, old: flashed.old } }),
  useForm: (initial: Record<string, unknown>) => {
    const [data, setState] = useState(initial)
    const current = { ...data }
    return {
      data,
      processing: false,
      errors: {},
      setData: (key: string, value: unknown) => {
        current[key] = value
        setState((previous) => ({ ...previous, [key]: value }))
      },
      post: (url: string) => submitted.push({ url, data: { ...current } }),
      reset: vi.fn(),
    }
  },
  router: { post: vi.fn(), get: vi.fn(), visit: vi.fn() },
  Link: ({ children, href, ...props }: { children: React.ReactNode; href: string; [key: string]: unknown }) => {
    const attributes = { ...props }
    delete attributes.preserveState
    delete attributes.preserveScroll
    return <a href={href} {...attributes}>{children}</a>
  },
}))

function ownerDrawer(): RoleDrawerType {
  return {
    kind: 'form',
    title: 'Edit role',
    subtitle: '',
    close_url: '/admin/roles',
    action: '/admin/roles/7',
    creating: false,
    form: {
      name: 'owner',
      display_name: 'Tenant owner',
      display_name_label: 'Team owner',
      description: 'Explicit administration permissions for this tenant',
      description_label: 'Administration permissions for your Team',
      permissions: [],
      permission_values: [],
    },
    permission_groups: [{
      key: 'access',
      module: 'Access',
      selected: 0,
      permissions: [{
        id: 11,
        value: '11',
        name: 'access.users.view',
        description: 'View users',
        checked: false,
        disabled: false,
      }],
    }],
  }
}

function open(drawer = ownerDrawer()) {
  return render(<ConfirmProvider><RoleDrawer drawer={drawer} /></ConfirmProvider>)
}

function save() {
  fireEvent.submit(document.querySelector('#role-form')!)
  return submitted.at(-1)!
}

describe('known default role labels', () => {
  beforeEach(() => {
    submitted.length = 0
    flashed.old = {}
    flashed.errors = {}
  })

  it('shows familiar labels but submits stored defaults after unrelated permission edits', () => {
    open()
    expect(screen.getByLabelText(/^Title/)).toHaveValue('Team owner')
    expect(screen.getByLabelText(/^Description/)).toHaveValue('Administration permissions for your Team')
    fireEvent.click(document.querySelector('input[name="permissions[]"][type="checkbox"][value="11"]')!)

    const result = save()
    expect(result.url).toBe('/admin/roles/7')
    expect(result.data).toMatchObject({
      name: 'owner',
      display_name: 'Tenant owner',
      description: 'Explicit administration permissions for this tenant',
      permissions: ['11'],
    })
    expect(result.data).not.toHaveProperty('display_name_label')
    expect(result.data).not.toHaveProperty('description_label')
  })

  it('submits only the edited field and keeps that text literal while editing', () => {
    open()
    const title = screen.getByLabelText(/^Title/)
    fireEvent.change(title, { target: { value: 'Our team lead' } })
    expect(save().data).toMatchObject({
      display_name: 'Our team lead',
      description: 'Explicit administration permissions for this tenant',
    })

    // Typing the original default is still an explicit edit, not a new label.
    fireEvent.change(title, { target: { value: 'Tenant owner' } })
    expect(title).toHaveValue('Tenant owner')
    fireEvent.change(screen.getByLabelText(/^Description/), { target: { value: '' } })
    expect(save().data).toMatchObject({ display_name: 'Tenant owner', description: '' })
  })

  it('preserves custom and empty stored values verbatim', () => {
    const drawer = ownerDrawer()
    drawer.form = {
      name: 'owner',
      display_name: '  Our custom tenant owner  ',
      description: '',
      permissions: [],
      permission_values: [],
    }
    open(drawer)
    expect(screen.getByLabelText(/^Title/)).toHaveValue('  Our custom tenant owner  ')
    expect(screen.getByLabelText(/^Description/)).toHaveValue('')
    expect(save().data).toMatchObject({ display_name: '  Our custom tenant owner  ', description: '' })
  })

  it('keeps untouched labels through a permission validation redirect and props refresh', () => {
    const { rerender } = open()
    fireEvent.click(document.querySelector('input[name="permissions[]"][type="checkbox"][value="11"]')!)
    const attempted = save().data
    flashed.old = { ...attempted }
    const accessError = 'You can only grant access that you hold.'
    flashed.errors = { access: accessError }

    // The server returns the same role action, flashes all submitted fields,
    // and keeps labels for effective values equal to the stored defaults.
    const returned = ownerDrawer()
    rerender(<ConfirmProvider><RoleDrawer drawer={returned} /></ConfirmProvider>)
    expect(screen.getByRole('alert')).toHaveTextContent(accessError)
    expect(screen.getByLabelText(/^Title/)).toHaveValue('Team owner')
    expect(screen.getByLabelText(/^Description/)).toHaveValue('Administration permissions for your Team')
    expect(save().data).toEqual(attempted)
  })

  it.each([
    { title: 'Our lead', description: '' },
    { title: 'Tenant owner', description: 'Explicit administration permissions for this tenant' },
  ])('keeps explicit edits literal through a validation redirect: $title / $description', ({ title, description }) => {
    const { rerender } = open()
    fireEvent.change(screen.getByLabelText(/^Title/), { target: { value: 'Our lead' } })
    fireEvent.change(screen.getByLabelText(/^Title/), { target: { value: title } })
    fireEvent.change(screen.getByLabelText(/^Description/), { target: { value: 'Our rules' } })
    fireEvent.change(screen.getByLabelText(/^Description/), { target: { value: description } })
    const attempted = save().data
    flashed.old = { ...attempted }
    flashed.errors = { access: 'You can only grant access that you hold.' }

    const returned = ownerDrawer()
    if (returned.form!.display_name !== title) delete returned.form!.display_name_label
    if (returned.form!.description !== description) delete returned.form!.description_label
    returned.form!.display_name = title
    returned.form!.description = description
    rerender(<ConfirmProvider><RoleDrawer drawer={returned} /></ConfirmProvider>)
    expect(screen.getByLabelText(/^Title/)).toHaveValue(title)
    expect(screen.getByLabelText(/^Description/)).toHaveValue(description)
    expect(save().data).toEqual(attempted)
  })
})
