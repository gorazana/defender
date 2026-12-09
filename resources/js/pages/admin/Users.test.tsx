import React from 'react'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { router } from '@inertiajs/react'
import Users from './Users'
import { ConfirmProvider } from '@core/components/ConfirmDialog'
import type { UsersPage } from '../../types/generated'

vi.mock('@inertiajs/react', () => ({
  usePage: () => ({
    props: {
      csrf_token: 'test-csrf-token',
      errors: {},
    },
  }),
  useForm: (initial: Record<string, unknown>) => ({
    data: initial,
    processing: false,
    errors: {},
    setData: vi.fn(),
    post: vi.fn(),
    submit: vi.fn(),
    reset: vi.fn(),
  }),
  router: {
    post: vi.fn(),
    get: vi.fn(),
    visit: vi.fn(),
  },
  Link: ({
    children,
    href,
    ...props
  }: {
    children: React.ReactNode
    href: string
    [key: string]: unknown
  }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}))

describe('Users Page', () => {
  const defaultProps: UsersPage = {
    rows: [
      {
        id: 1,
        key: '1',
        name: 'Head Administrator',
        email: 'admin@example.test',
        status: 'active',
        roles: ['Administrator'],
        lastActive: '5 minutes ago',
        lastActiveAt: '2026-11-09T06:00:00Z',
        createdAt: '1 Jan 2026',
        createdAtIso: '2026-01-01T00:00:00Z',
        viewUrl: '/admin/users/1',
        isSelf: true,
        menu: [{ label: 'View', href: '/admin/users/1' }],
      },
      {
        id: 2,
        key: '2',
        name: 'Office Clerk',
        email: 'clerk@example.test',
        status: 'active',
        roles: ['Office viewer'],
        lastActive: undefined,
        lastActiveAt: undefined,
        createdAt: '2 Jan 2026',
        createdAtIso: '2026-01-02T00:00:00Z',
        viewUrl: '/admin/users/2',
        isSelf: false,
        menu: [
          { label: 'View', href: '/admin/users/2' },
          { label: 'Edit', href: '/admin/users/2/edit' },
          {
            label: 'Deactivate',
            action: '/admin/users/2/status',
            confirm: 'Deactivate Office Clerk?',
          },
          {
            label: 'Delete',
            action: '/admin/users/2/delete',
            confirm: 'Delete Office Clerk?',
          },
        ],
      },
    ],
    total: 2,
    query: {
      search: '',
      status: '',
      roleId: 0,
      sort: 'name',
      page: 1,
      perPage: 25,
    },
    columns: [
      { key: 'name', label: 'Name', sortable: true },
      { key: 'email', label: 'Email', sortable: true },
      { key: 'status', label: 'Status' },
      { key: 'roles', label: 'Roles' },
      { key: 'last-active', label: 'Last active', sortable: true },
      { key: 'created', label: 'Created', sortable: true },
    ],
    pagination: {
      noun: 'users',
      total: 1,
      current: 1,
      from: 1,
      to: 2,
      count: 2,
      hasPrevious: false,
      hasNext: false,
      pages: [{ number: 1, current: true, url: '/admin/users?page=1' }],
      path: '/admin/users',
      perPage: 25, sizes: [], hidden: {},
    },
    can: {
      create: true,
      update: true,
      delete: true,
      bulk: true,
    },
    createUrl: '/admin/users/create',
    listUrl: '/admin/users',
    exportUrl: '/admin/users/export',
    filterMenu: {
      label: 'Filters',
      glyph: 'filter',
      form: 'users-query',
      count: 0,
      clear: '/admin/users',
      groups: [
        {
          legend: 'Status',
          name: 'status',
          options: [
            { value: '', label: 'All statuses', selected: true },
            { value: 'active', label: 'Active', selected: false },
            { value: 'inactive', label: 'Inactive', selected: false },
          ],
        },
      ],
    },
    filterChips: [],
    sortMenu: {
      label: 'Sort',
      glyph: 'sort',
      form: 'users-query',
      current: 'Name (A–Z)',
      active: false,
      groups: [
        {
          legend: 'Sort by',
          name: 'sort',
          options: [
            { value: 'name', label: 'Name (A–Z)', selected: true },
            { value: 'name_desc', label: 'Name (Z–A)', selected: false },
          ],
        },
      ],
    },
    bulkRoles: [
      { value: 'role:1', label: 'Administrator' },
      { value: 'role:2', label: 'Office viewer' },
    ],
    closeUrl: '/admin/users',
  }

  it('renders the users directory with table rows and actions', () => {
    render(
      <ConfirmProvider>
        <Users {...defaultProps} />
      </ConfirmProvider>,
    )

    expect(screen.getByRole('heading', { name: 'Users' })).toBeInTheDocument()
    expect(screen.getByText('Head Administrator')).toBeInTheDocument()
    expect(screen.getByText('You')).toBeInTheDocument()
    expect(screen.getByText('Office Clerk')).toBeInTheDocument()
    expect(screen.getByText('admin@example.test')).toBeInTheDocument()
    expect(screen.getByText('clerk@example.test')).toBeInTheDocument()
    expect(screen.getByText('Never signed in')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /New user/i })).toBeInTheDocument()
  })

  it('renders an account whose roles arrive as null (UX-W1-01)', () => {
    const roleless = { ...defaultProps.rows[1]!, id: 3, name: 'Roleless Person', roles: null as unknown as string[] }
    render(
      <ConfirmProvider>
        <Users {...defaultProps} rows={[roleless]} total={1} />
      </ConfirmProvider>,
    )
    expect(screen.getByText('Roleless Person')).toBeInTheDocument()
    expect(screen.getByText('No roles')).toBeInTheDocument()
  })

  it('renders empty state when rows array is empty', () => {
    render(
      <ConfirmProvider>
        <Users {...defaultProps} rows={[]} total={0} inviteHelpUrl="/guidance/access.invite" />
      </ConfirmProvider>,
    )

    expect(screen.getByText('No users yet.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Learn how' })).toHaveAttribute('href', '/guidance/access.invite')
    expect(
      screen.getByText('Add the first account for your Organisation.'),
    ).toBeInTheDocument()
  })

  it('renders view drawer when drawer prop has kind view', () => {
    const propsWithDrawer: UsersPage = {
      ...defaultProps,
      drawer: {
        kind: 'view',
        title: 'Office Clerk',
        subtitle: 'clerk@example.test',
        closeUrl: '/admin/users',
        view: {
          id: 2,
          name: 'Office Clerk',
          email: 'clerk@example.test',
          status: 'active',
          active: true,
          lastActive: undefined,
          lastActiveAt: undefined,
          createdAt: '2 Jan 2026',
          updatedAt: '2 Jan 2026, 10:00',
          createdAtIso: '2026-01-02T00:00:00Z',
          updatedAtIso: '2026-01-02T10:00:00Z',
          roles: ['Office viewer'],
          effective: [
            {
              key: 'access',
              module: 'Access',
              selected: 1,
              permissions: [
                {
                  id: 10,
                  value: '10',
                  name: 'access.users.view',
                  description: 'View user directory',
                  checked: true,
                  disabled: false,
                },
              ],
            },
          ],
          directPermissions: [],
          directCount: 0,
          manageable: true,
          canEdit: true,
          canChangeStatus: true,
          canDelete: true,
          editUrl: '/admin/users/2/edit',
          statusAction: '/admin/users/2/status',
          deleteAction: '/admin/users/2/delete',
        },
      },
    }

    render(
      <ConfirmProvider>
        <Users {...propsWithDrawer} />
      </ConfirmProvider>,
    )

    expect(screen.getAllByText('Office Clerk').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('Effective access')).toBeInTheDocument()
    expect(screen.getByText('access.users.view')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Edit user/i })).toBeInTheDocument()
  })

  it('renders form drawer when drawer prop has kind create or edit', () => {
    const propsWithCreateDrawer: UsersPage = {
      ...defaultProps,
      drawer: {
        kind: 'create',
        title: 'New user',
        subtitle: 'Create an account, then choose its roles and access.',
        closeUrl: '/admin/users',
        form: {
          creating: true,
          isSelf: false,
          name: '',
          email: '',
          status: 'active',
          statusOptions: [
            { value: 'active', label: 'Active', selected: true },
            { value: 'inactive', label: 'Inactive', selected: false },
          ],
          roleOptions: [
            {
              id: 2,
              value: '2',
              name: 'Office viewer',
              description: 'Reads directory',
              permissions: 1,
              checked: false,
              disabled: false,
              permissionIds: '10',
            },
          ],
          permissionGroups: [
            {
              key: 'access',
              module: 'Access',
              selected: 0,
              permissions: [
                {
                  id: 10,
                  value: '10',
                  name: 'access.users.view',
                  description: 'View user directory',
                  checked: false,
                  disabled: false,
                },
              ],
            },
          ],
          action: '/admin/users',
          returnUrl: '/admin/users',
          mailReady: true,
        },
      },
    }

    render(
      <ConfirmProvider>
        <Users {...propsWithCreateDrawer} />
      </ConfirmProvider>,
    )
    expect(screen.queryByLabelText(/Invite by email/i)).toBeNull()

    expect(
      screen.getByText('Create an account, then choose its roles and access.'),
    ).toBeInTheDocument()
    expect(screen.getByLabelText(/Full name/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/Email address/i)).toBeInTheDocument()
    expect(document.querySelector('input[type="password"]')).toBeNull()
    expect(
      screen.getByText('They receive a one-time invitation link by email and choose their own password. The link is also shown to you once.'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Create user/i }),
    ).toBeInTheDocument()
  })
  it('preserves filters for selected export and uses server sort metadata', () => {
    render(
      <ConfirmProvider>
        <Users
          {...defaultProps}
          listUrl="/admin/users?q=office&page=2"
          exportUrl="/admin/users/export?q=office"
          columns={[
            {
              key: 'name',
              label: 'Name',
              sortable: true,
              sort: 'name_desc',
              active: true,
            },
          ]}
        />
      </ConfirmProvider>,
    )
    expect(screen.getByRole('link', { name: 'Name' })).toHaveAttribute(
      'href',
      '/admin/users?q=office&sort=name_desc',
    )
    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Select Office Clerk' }),
    )
    expect(
      screen.getByRole('button', { name: 'Export selected' }),
    ).toHaveAttribute('data-bulk-export', '/admin/users/export?q=office&ids=2')
  })
  it('posts and exports exact decimal row keys above 2^53 (ACC-IDS-01)', () => {
    const big = '1080863910568919041'
    const rows = [{ ...defaultProps.rows[1]!, id: Number(big), key: big }]
    render(<ConfirmProvider><Users {...defaultProps} rows={rows} /></ConfirmProvider>)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Office Clerk' }))
    expect(
      screen.getByRole('button', { name: 'Export selected' }),
    ).toHaveAttribute('data-bulk-export', `/admin/users/export?ids=${big}`)
    fireEvent.click(screen.getByRole('button', { name: /^Activate$/ }))
    expect(router.post).toHaveBeenCalledWith('/admin/users/bulk', expect.objectContaining({ 'ids[]': [big] }), expect.objectContaining({ onSuccess: expect.any(Function) }))
  })
  it('clears the selection once a bulk action succeeds (PERF-F10a)', () => {
    vi.mocked(router.post).mockReset()
    vi.mocked(router.post).mockImplementation(((_url: string, _data: unknown, options?: { onSuccess?: () => void }) => {
      options?.onSuccess?.()
    }) as unknown as typeof router.post)
    render(<ConfirmProvider><Users {...defaultProps} /></ConfirmProvider>)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Office Clerk' }))
    expect(screen.getByRole('checkbox', { name: 'Select Office Clerk' })).toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: /^Activate$/ }))
    expect(router.post).toHaveBeenCalledWith('/admin/users/bulk', expect.objectContaining({ action: 'activate' }), expect.objectContaining({ onSuccess: expect.any(Function) }))
    expect(screen.getByRole('checkbox', { name: 'Select Office Clerk' })).not.toBeChecked()
    vi.mocked(router.post).mockReset()
  })
  it('renders a roleless API row whose roles are null', () => {
    const rows = [{ ...defaultProps.rows[1]!, roles: null as unknown as string[] }]
    render(<ConfirmProvider><Users {...defaultProps} rows={rows} /></ConfirmProvider>)
    expect(screen.getByText('No roles')).toBeInTheDocument()
  })

  it('renders the roleless account drawer with the existing empty-role message', () => {
    render(<ConfirmProvider><Users {...defaultProps} drawer={{ kind: 'view', title: 'Office Clerk', subtitle: '', closeUrl: '/admin/users', view: {
      id: 2, name: 'Office Clerk', email: 'clerk@example.test', status: 'active', active: true,
      createdAt: '', updatedAt: '', createdAtIso: '', updatedAtIso: '', roles: null as unknown as string[],
      effective: [], directPermissions: [], directCount: 0, manageable: false, canEdit: false,
      canChangeStatus: false, canDelete: false, editUrl: '', statusAction: '', deleteAction: '',
    } }} /></ConfirmProvider>)
    expect(screen.getByText('No roles assigned.')).toBeInTheDocument()
  })

  it('labels the editable account status exactly once', () => {
    render(<ConfirmProvider><Users {...defaultProps} drawer={{ kind: 'edit', title: 'Edit Office Clerk', subtitle: '', closeUrl: '/admin/users', form: {
      creating: false, isSelf: false, name: 'Office Clerk', email: 'clerk@example.test', status: 'active',
      statusOptions: [{ value: 'active', label: 'Active', selected: true }], roleOptions: [], permissionGroups: [],
      action: '/admin/users/2', returnUrl: '/admin/users', mailReady: false,
    } }} /></ConfirmProvider>)
    const status = screen.getByRole('combobox', { name: /^Status$/ })
    expect(status).toHaveValue('active')
    expect(document.querySelectorAll('label[for="status"]')).toHaveLength(1)
  })

  it('sends a reset link only after confirmation, with no password fields', async () => {
    vi.mocked(router.post).mockClear()
    render(<ConfirmProvider><Users {...defaultProps} drawer={{ kind: 'view', title: 'Office Clerk', subtitle: '', closeUrl: '/admin/users', view: {
      id: 2, name: 'Office Clerk', email: 'clerk@example.test', status: 'active', active: true,
      createdAt: '', updatedAt: '', createdAtIso: '', updatedAtIso: '', roles: [],
      effective: [], directPermissions: [], directCount: 0, manageable: true, canEdit: false,
      canChangeStatus: false, canDelete: false, editUrl: '', statusAction: '', deleteAction: '',
      resetLinkAction: '/admin/users/2/reset-link',
    } }} /></ConfirmProvider>)
    expect(document.querySelector('input[type="password"]')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Send reset link' }))
    const dialog = await screen.findByRole('dialog', { name: 'Send reset link' })
    expect(dialog).toHaveTextContent('Send Office Clerk a password reset link?')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Send reset link' })).not.toBeInTheDocument())
    expect(router.post).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Send reset link' }))
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Send reset link' })).getByRole('button', { name: 'Send reset link' }))
    await waitFor(() => expect(router.post).toHaveBeenCalledWith('/admin/users/2/reset-link', { return: '/admin/users' }))
  })

  it('says whether a pending reset link was emailed', () => {
    for (const [resetMailed, label] of [[true, /· Emailed/], [false, /· Not emailed/]] as const) {
      const { unmount } = render(<ConfirmProvider><Users {...defaultProps} drawer={{ kind: 'view', title: 'Office Clerk', subtitle: '', closeUrl: '/admin/users', view: {
        id: 2, name: 'Office Clerk', email: 'clerk@example.test', status: 'active', active: true,
        createdAt: '', updatedAt: '', createdAtIso: '', updatedAtIso: '', roles: [],
        effective: [], directPermissions: [], directCount: 0, manageable: true, canEdit: false,
        canChangeStatus: false, canDelete: false, editUrl: '', statusAction: '', deleteAction: '',
        resetLinkAction: '/admin/users/2/reset-link', cancelResetAction: '/admin/users/2/reset-link/cancel', resetMailed,
      } }} /></ConfirmProvider>)
      expect(screen.getByText(label)).toHaveTextContent('Reset link pending')
      unmount()
    }
  })

  it('shows an issued link once with its account and lists pending invitations without links', () => {
    render(<ConfirmProvider><Users {...defaultProps}
      linkReveal={{ name: 'Office Clerk', email: 'clerk@example.test', purpose: 'invitation', url: 'http://localhost/invitation/Synthetic7Token9x', expiresAt: '2026-12-15T10:00:00Z', mailed: false }}
      invitations={[
        { id: 2, key: '2', name: 'Office Clerk', email: 'clerk@example.test', issuedAt: '2026-12-08T10:00:00Z', expiresAt: '2026-12-15T10:00:00Z', mailed: false, viewUrl: '/admin/users/2', newLinkAction: '/admin/users/2/invitation', withdrawAction: '/admin/users/2/invitation/withdraw' },
        { id: 3, key: '3', name: 'Mailed Clerk', email: 'mailed@example.test', issuedAt: '2026-12-08T10:00:00Z', expiresAt: '2026-12-15T10:00:00Z', mailed: true, viewUrl: '/admin/users/3' },
      ]} /></ConfirmProvider>)
    const reveal = screen.getByRole('region', { name: 'Invitation link — shown once' })
    expect(within(reveal).getByText('Office Clerk · clerk@example.test')).toBeInTheDocument()
    expect(within(reveal).getByText('http://localhost/invitation/Synthetic7Token9x')).toHaveAttribute('data-one-time-secret')
    const pending = screen.getByRole('region', { name: 'Pending invitations' })
    expect(within(pending).getByRole('button', { name: 'New link' })).toBeInTheDocument()
    // Each pending invitation says whether it was emailed (ADR-23 R64.3 §4).
    expect(within(pending).getByText('Office Clerk').closest('tr')).toHaveTextContent('Not emailed')
    expect(within(pending).getByText('Mailed Clerk').closest('tr')).toHaveTextContent(/· Emailed/)
    expect(within(pending).getByRole('button', { name: 'Withdraw invitation' })).toBeInTheDocument()
    expect(pending).not.toHaveTextContent('Synthetic7Token9x')
  })
})
