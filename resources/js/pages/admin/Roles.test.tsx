import React from 'react'
import { describe, it, expect, vi } from 'vitest'
import {
  render,
  screen,
  fireEvent,
  within,
  waitFor,
} from '@testing-library/react'
import { ConfirmProvider } from '@core/components'
import Roles from './Roles'
import { router } from '@inertiajs/react'
import type { RolesPage } from '../../types/generated'

const presetSetData = vi.hoisted(() => vi.fn())

vi.mock('@inertiajs/react', () => ({
  Link: ({
    children,
    href,
    ...props
  }: {
    children: React.ReactNode
    href: string
  }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
  router: {
    post: vi.fn(),
    visit: vi.fn(),
  },
  usePage: () => ({
    props: {
      csrf_token: 'test-csrf-token',
      errors: {},
    },
  }),
  useForm: () => ({
    data: {
      name: 'editor',
      display_name: 'Editor',
      description: 'Content editors',
      permissions: [1, 2],
    },
    setData: presetSetData,
    post: vi.fn(),
    processing: false,
    errors: {},
    reset: vi.fn(),
  }),
}))

const mockProps: RolesPage = {
  rows: [
    {
      id: 1,
      key: '1',
      name: 'Administrator',
      slug: 'admin',
      description: 'System administrator with full access',
      users: 3,
      permissions: 42,
      modules: ['Access', 'Tenancy'],
      view_url: '/admin/roles/1',
      menu: [
        { label: 'View', href: '/admin/roles/1', glyph: 'view' },
        { label: 'Members', href: '/admin/users?role=1', glyph: 'people' },
      ],
    },
    {
      id: 2,
      key: '2',
      name: 'Editor',
      slug: 'editor',
      description: 'Content editors with publishing access',
      users: 15,
      permissions: 12,
      modules: ['Courses'],
      view_url: '/admin/roles/2',
      menu: [{ label: 'View', href: '/admin/roles/2', glyph: 'view' }],
    },
  ],
  total: 2,
  shown: 2,
  assigned: 2,
  query: { search: '', usage: '', module: '', permission: '', sort: 'name' },
  can: { create: true, update: true, delete: true, bulk: true },
  filter_menu: {
    label: 'Filters',
    glyph: 'filter',
    form: 'roles-query',
    count: 0,
    clear: '/admin/roles',
    groups: [],
  },
  sort_menu: {
    label: 'Sort',
    glyph: 'sort',
    form: 'roles-query',
    current: 'Name',
    active: false,
    groups: [],
  },
  filter_chips: [],
  columns: [
    { key: 'description', label: 'Description' },
    { key: 'modules', label: 'Modules' },
    { key: 'members', label: 'Members' },
    { key: 'permissions', label: 'Permissions' },
  ],
  export_url: '/admin/roles/export',
  pagination: {
    noun: 'roles',
    total: 2,
    current: 1,
    from: 1,
    to: 2,
    count: 2,
    hasPrevious: false,
    hasNext: false,
    pages: [{ number: 1, url: '/admin/roles?page=1', current: true }],
    sizes: [
      { value: 25, label: '25', selected: true },
      { value: 50, label: '50', selected: false },
    ],
    path: '/admin/roles',
    perPage: 25, hidden: {},
  },
  create_url: '/admin/roles/create',
  list_url: '/admin/roles',
  close_url: '/admin/roles',
}

describe('Roles Page', () => {
  it('renders role directory, rows, and action triggers', () => {
    render(
      <ConfirmProvider>
        <Roles {...mockProps} />
      </ConfirmProvider>,
    )

    expect(
      screen.getByRole('heading', { name: 'Roles', level: 1 }),
    ).toBeInTheDocument()
    expect(screen.getByText('Administrator')).toBeInTheDocument()
    expect(screen.getByText('admin')).toBeInTheDocument()
    expect(screen.getByText('Editor')).toBeInTheDocument()
    expect(screen.getByText('editor')).toBeInTheDocument()
    expect(screen.getByText('New role')).toBeInTheDocument()
  })

  it('renders empty state when there are no roles', () => {
    render(
      <ConfirmProvider>
        <Roles {...mockProps} rows={[]} total={0} shown={0} />
      </ConfirmProvider>,
    )

    expect(screen.getByText('No roles yet.')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Create a role to group permissions for a job in your Organisation.',
      ),
    ).toBeInTheDocument()
  })

  it('renders view drawer with facts and members', () => {
    const propsWithDrawer: RolesPage = {
      ...mockProps,
      drawer: {
        kind: 'view',
        title: 'Administrator',
        subtitle: 'Full access role',
        close_url: '/admin/roles',
        role: {
          id: 1,
          name: 'Administrator',
          slug: 'admin',
          description: 'Full access role',
          member_total: 3,
          permission_total: 42,
          updated_at: '2026-11-08T12:00:00Z',
          members: [
            { id: 101, name: 'Ada Lovelace', email: 'ada@example.test', view_url: '/admin/users/101' },
            { id: 102, name: 'Alan Turing', email: 'alan@example.test', view_url: '/admin/users/102' },
          ],
          more_members: true,
          members_link: '/admin/users?role=1',
          manageable: true,
          can_edit: true,
          can_delete: false,
          edit_url: '/admin/roles/1/edit',
          delete_action: '/admin/roles/1/delete',
          grouped: [
            {
              key: 'access',
              module: 'Access',
              selected: 1,
              permissions: [
                {
                  id: 1,
                  value: '1',
                  name: 'access.users.view',
                  description: 'View user accounts',
                  checked: true,
                  disabled: false,
                },
              ],
            },
          ],
        },
      },
    }

    render(
      <ConfirmProvider>
        <Roles {...propsWithDrawer} />
      </ConfirmProvider>,
    )

    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByText('Ada Lovelace')).toBeInTheDocument()
    expect(screen.getByText('ada@example.test')).toBeInTheDocument()
    expect(screen.getByText('View all 3 members')).toBeInTheDocument()
    expect(screen.getByText('Edit role')).toBeInTheDocument()
  })

  it('renders form drawer for role creation', () => {
    const propsWithCreateDrawer: RolesPage = {
      ...mockProps,
      drawer: {
        kind: 'form',
        title: 'New role',
        subtitle: 'Name the role, then choose what its members can do.',
        close_url: '/admin/roles',
        return_url: '/admin/roles',
        action: '/admin/roles',
        creating: true,
        form: {
          name: '',
          display_name: '',
          description: '',
          permissions: [],
          permission_values: [],
        },
        permission_groups: [
          {
            key: 'access',
            module: 'Access',
            selected: 0,
            permissions: [
              {
                id: 1,
                value: '1',
                name: 'access.users.view',
                description: 'View user accounts',
                checked: false,
                disabled: false,
              },
            ],
          },
        ],
      },
    }

    render(
      <ConfirmProvider>
        <Roles {...propsWithCreateDrawer} />
      </ConfirmProvider>,
    )

    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByLabelText(/Title/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/Role code/i)).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Create role' }),
    ).toBeInTheDocument()
  })
  it('offers a preset as an editable starting point for a new organisation role', async () => {
    presetSetData.mockClear()
    const drawer = {
      kind: 'form' as const,
      title: 'New role',
      subtitle: '',
      close_url: '/admin/roles',
      return_url: '/admin/roles',
      action: '/admin/roles',
      creating: true,
      form: {
        name: '',
        display_name: '',
        description: '',
        permissions: [],
        permission_values: [],
      },
      permission_groups: [
        {
          key: 'access',
          module: 'Access',
          selected: 0,
          permissions: [
            { id: 1, value: '1', name: 'access.users.view', description: 'View accounts', checked: false, disabled: false },
          ],
        },
      ],
      presets: [
        { key: 'records_officer', label: 'Records officer', permission_values: ['1'] },
        { key: 'self_service', label: 'Member', permission_values: ['1'] },
      ],
    }
    render(<ConfirmProvider><Roles {...mockProps} drawer={drawer} /></ConfirmProvider>)

    const preset = screen.getByRole('combobox', { name: /start from a preset/i })
    fireEvent.focus(preset)
    fireEvent.mouseDown(await screen.findByRole('option', {name:/Records officer/}))
    expect(document.querySelector('input[name="role-preset"]')).toHaveValue('records_officer')
    const updater = presetSetData.mock.calls.find(([value]) => typeof value === 'function')?.[0] as
      | ((old: { name: string; display_name: string; permissions: string[] }) =>
        { name: string; display_name: string; permissions: string[] })
      | undefined
    expect(updater).toBeDefined()
    expect(updater?.({ name: '', display_name: '', permissions: [] })).toEqual({
      name: 'records_officer', display_name: 'Records officer', permissions: ['1'],
    })
    // The preset is NOT a locked role: both visible fields remain editable.
    expect(screen.getByLabelText(/Role code/i)).not.toHaveAttribute('readonly')
    expect(screen.getByLabelText(/Title/i)).not.toHaveAttribute('readonly')
  })

  it('requires confirmation before bulk deletion and permits cancellation', async () => {
    vi.mocked(router.post).mockClear()
    render(
      <ConfirmProvider>
        <Roles {...mockProps} />
      </ConfirmProvider>,
    )
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Editor' }))
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(router.post).not.toHaveBeenCalled()
    fireEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Cancel',
      }),
    )
    expect(router.post).not.toHaveBeenCalled()
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Delete' })).not.toBeDisabled(),
    )
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
    fireEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Delete roles',
      }),
    )
    await waitFor(() =>
      expect(router.post).toHaveBeenCalledWith(
        '/admin/roles/bulk',
        expect.objectContaining({ action: 'delete', 'ids[]': ['2'] }),
        expect.objectContaining({ onFinish: expect.any(Function) }),
      ),
    )
  })
  it('clears the selection after a bulk delete and drops rows that are gone (PERF-F10a)', async () => {
    vi.mocked(router.post).mockReset()
    vi.mocked(router.post).mockImplementation(((_url: string, _data: unknown, options?: { onSuccess?: () => void; onFinish?: () => void }) => {
      options?.onSuccess?.()
      options?.onFinish?.()
    }) as unknown as typeof router.post)
    const view = render(
      <ConfirmProvider>
        <Roles {...mockProps} />
      </ConfirmProvider>,
    )
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Editor' }))
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete roles' }))
    await waitFor(() => expect(router.post).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByRole('checkbox', { name: 'Select Editor' })).not.toBeChecked())
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Editor' }))
    expect(screen.getByRole('checkbox', { name: 'Select Editor' })).toBeChecked()
    view.rerender(
      <ConfirmProvider>
        <Roles {...mockProps} rows={mockProps.rows.filter((r) => r.key !== '2')} />
      </ConfirmProvider>,
    )
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Export selected' })).toBeNull())
    vi.mocked(router.post).mockReset()
  })
  it('preserves filters in selected export and header sorting', () => {
    render(
      <ConfirmProvider>
        <Roles
          {...mockProps}
          list_url="/admin/roles?module=access&page=2"
          export_url="/admin/roles/export?module=access"
        />
      </ConfirmProvider>,
    )
    expect(screen.getByRole('link', { name: 'Members' })).toHaveAttribute(
      'href',
      '/admin/roles?module=access&sort=members',
    )
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Editor' }))
    expect(
      screen.getByRole('button', { name: 'Export selected' }),
    ).toHaveAttribute(
      'data-bulk-export',
      '/admin/roles/export?module=access&ids=2',
    )
  })
})
