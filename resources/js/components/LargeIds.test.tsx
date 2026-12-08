// ACC-IDS-01: tenant role and permission IDs exceed 2^53. The pickers and
// drawers must keep them as exact decimal strings from props to submission.
import React, { useState } from 'react'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ConfirmProvider } from '@core/components/ConfirmDialog'
import { UserDrawer } from './UserDrawer'
import { RoleDrawer } from './RoleDrawer'
import type {
  RoleDrawer as RoleDrawerType,
  UserDrawer as UserDrawerType,
} from '../types/generated'

const submitted = vi.hoisted(() => [] as { url: string; data: Record<string, unknown> }[])

vi.mock('@inertiajs/react', () => ({
  usePage: () => ({ props: { csrf_token: 'test-csrf-token', errors: {} } }),
  useForm: (initial: Record<string, unknown>) => {
    const [data, setState] = useState(initial)
    // Track the latest value synchronously, as Inertia's form does.
    const current = { ...data }
    const setData = (key: string, value: unknown) => {
      current[key] = value
      setState((prev) => ({ ...prev, [key]: value }))
    }
    const record = (url: string) => submitted.push({ url, data: { ...current } })
    return {
      data,
      processing: false,
      errors: {},
      setData,
      post: (url: string) => record(url),
      submit: (_method: string, url: string) => record(url),
      reset: vi.fn(),
    }
  },
  router: { post: vi.fn(), get: vi.fn(), visit: vi.fn() },
  Link: ({ children, href, ...rest }: { children: React.ReactNode; href: string; [k: string]: unknown }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))

// Neither is a safe integer: Number() would round both.
const ROLE_ID = '1080863910568919041'
const PERMISSION_ID = '4611686018427387903'

describe('large tenant IDs', () => {
  beforeEach(() => {
    submitted.length = 0
  })

  it('keeps the two test IDs outside the safe integer range', () => {
    for (const id of [ROLE_ID, PERMISSION_ID]) {
      expect(Number.isSafeInteger(Number(id))).toBe(false)
      expect(String(Number(id))).not.toBe(id)
    }
  })

  it('submits exact role and permission strings from the user drawer', async () => {
    const drawer: UserDrawerType = {
      kind: 'create',
      title: 'New user',
      subtitle: '',
      closeUrl: '/admin/users',
      form: {
        creating: true,
        isSelf: false,
        name: 'Ada',
        email: 'ada@example.test',
        status: 'active',
        statusOptions: [{ value: 'active', label: 'Active', selected: true }],
        roleOptions: [
          {
            id: Number(ROLE_ID),
            value: ROLE_ID,
            name: 'Office viewer',
            description: '',
            permissions: 1,
            checked: false,
            disabled: false,
            permissionIds: PERMISSION_ID,
          },
        ],
        permissionGroups: [
          {
            key: 'access',
            module: 'Access',
            selected: 0,
            permissions: [
              {
                id: Number(PERMISSION_ID),
                value: PERMISSION_ID,
                name: 'access.users.view',
                description: 'View users',
                checked: false,
                disabled: false,
              },
            ],
          },
        ],
        action: '/admin/users',
        returnUrl: '/admin/users',
        mailReady: false,
      },
    }
    render(
      <ConfirmProvider>
        <UserDrawer drawer={drawer} closeUrl="/admin/users" />
      </ConfirmProvider>,
    )

    // PERF-F10b: roles are chosen from the shared SearchPicker; the option
    // keeps its id `role-option-<exact id>`.
    fireEvent.focus(screen.getByRole('combobox', { name: 'Choose roles' }))
    await screen.findByRole('option', { name: /Office viewer/ })
    const role = document.querySelector<HTMLElement>(`#role-option-${ROLE_ID}`)!
    expect(role).toHaveAttribute('role', 'option')
    fireEvent.mouseDown(role)
    const permission = document.querySelector<HTMLInputElement>(
      `input[name="permissions[]"][type="checkbox"][value="${PERMISSION_ID}"]`,
    )!
    fireEvent.click(permission)

    // The role's permission is shown as inherited, matched by exact string.
    expect(document.querySelector(`[data-permission-id="${PERMISSION_ID}"] [data-inherited]`)).not.toBeNull()
    // Hidden inputs carry the exact decimal strings.
    expect(document.querySelector(`input[type="hidden"][name="roles[]"]`)).toHaveValue(ROLE_ID)
    expect(document.querySelector(`input[type="hidden"][name="permissions[]"]`)).toHaveValue(PERMISSION_ID)

    fireEvent.submit(document.querySelector('form[data-access-form]')!)
    const last = submitted.at(-1)!
    expect(last.url).toBe('/admin/users')
    expect(last.data.roles).toEqual([ROLE_ID])
    expect(last.data.permissions).toEqual([PERMISSION_ID])
  })

  it('submits exact permission strings from the role drawer', () => {
    const drawer: RoleDrawerType = {
      kind: 'form',
      title: 'Edit role',
      subtitle: '',
      close_url: '/admin/roles',
      return_url: '/admin/roles',
      action: `/admin/roles/${ROLE_ID}`,
      creating: false,
      form: {
        name: 'viewer',
        display_name: 'Viewer',
        description: '',
        permissions: [Number(PERMISSION_ID)],
        permission_values: [PERMISSION_ID],
      },
      permission_groups: [
        {
          key: 'access',
          module: 'Access',
          selected: 1,
          permissions: [
            {
              id: Number(PERMISSION_ID),
              value: PERMISSION_ID,
              name: 'access.users.view',
              description: 'View users',
              checked: true,
              disabled: false,
            },
            {
              id: Number(ROLE_ID),
              value: ROLE_ID,
              name: 'access.users.update',
              description: 'Edit users',
              checked: false,
              disabled: false,
            },
          ],
        },
      ],
    }
    render(
      <ConfirmProvider>
        <RoleDrawer drawer={drawer} />
      </ConfirmProvider>,
    )

    const seeded = document.querySelector<HTMLInputElement>(`input[name="permissions[]"][value="${PERMISSION_ID}"]`)!
    expect(seeded.checked).toBe(true)
    fireEvent.click(document.querySelector(`input[name="permissions[]"][value="${ROLE_ID}"]`)!)

    fireEvent.submit(document.querySelector('#role-form')!)
    const last = submitted.at(-1)!
    expect(last.url).toBe(`/admin/roles/${ROLE_ID}`)
    expect(last.data.permissions).toEqual([PERMISSION_ID, ROLE_ID])
  })

  it('links role members through the server URL', () => {
    const drawer: RoleDrawerType = {
      kind: 'view',
      title: 'Viewer',
      subtitle: '',
      close_url: '/admin/roles',
      role: {
        id: 1,
        name: 'Viewer',
        slug: 'viewer',
        description: '',
        member_total: 1,
        permission_total: 0,
        updated_at: '2026-11-08T12:00:00Z',
        members: [{ id: Number(ROLE_ID), name: 'Ada', email: 'ada@example.test', view_url: `/admin/users/${ROLE_ID}` }],
        more_members: false,
        members_link: '',
        manageable: false,
        can_edit: false,
        can_delete: false,
        edit_url: '',
        delete_action: '',
        grouped: [],
      },
    }
    render(
      <ConfirmProvider>
        <RoleDrawer drawer={drawer} />
      </ConfirmProvider>,
    )
    expect(screen.getByText('Ada').closest('a')).toHaveAttribute('href', `/admin/users/${ROLE_ID}`)
  })
})
