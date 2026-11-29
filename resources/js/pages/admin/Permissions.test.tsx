import React from 'react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import Permissions from './Permissions'
import axe from 'axe-core'
import type { PermissionsPage } from '../../types/generated'
vi.mock('@inertiajs/react', () => ({
  Link: ({
    children,
    href,
    ...rest
  }: {
    children: React.ReactNode
    href: string
  }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
  router: { visit: vi.fn() },
  usePage: () => ({ version: 'asset-v1', props: { csrf_token: 'test' } }),
}))
const props: PermissionsPage = {
  rows: [
    {
      id: 1,
      key: '1',
      name: 'access.users.view',
      description: 'View users.',
      module: 'Access',
      roles: ['Administrator'],
      direct_users: 2,
      menu: [
        {
          label: 'Roles with this permission',
          href: '/admin/roles?permission=access.users.view',
          glyph: 'roles',
        },
      ],
    },
  ],
  total: 1,
  shown: 1,
  query: { search: '', module: '', usage: '', sort: 'module', per_page: 25 },
  columns: [
    {
      key: 'name',
      label: 'Permission',
      sort_url: '/admin/permissions?sort=name',
    },
    {
      key: 'module',
      label: 'Module',
      sort_url: '/admin/permissions?sort=module',
    },
    {
      key: 'roles',
      label: 'Granted by roles',
      sort_url: '/admin/permissions?sort=roles',
    },
    {
      key: 'direct',
      label: 'Direct grants',
      sort_url: '/admin/permissions?sort=direct',
    },
  ],
  filter_menu: {
    label: 'Filters',
    glyph: 'filter',
    form: 'permissions-query',
    count: 0,
    clear: '/admin/permissions',
    groups: [],
  },
  sort_menu: {
    label: 'Sort',
    glyph: 'sort',
    form: 'permissions-query',
    current: 'Module',
    active: false,
    groups: [],
  },
  filter_chips: [],
  export_url: '/admin/permissions/export?q=users',
  list_url: '/admin/permissions',
  pagination: {
    noun: 'permissions',
    total: 1,
    current: 1,
    from: 1,
    to: 1,
    count: 1,
    hasPrevious: false,
    hasNext: false,
    pages: [],
    path: '/admin/permissions',
    perPage: 25, sizes: [], hidden: {},
  },
}
afterEach(() => vi.unstubAllGlobals())
describe('Permissions', () => {
  it('renders a read-only catalogue with server sorting and grant details', () => {
    render(<Permissions {...props} />)
    expect(screen.getByText('access.users.view')).toBeInTheDocument()
    expect(screen.getByText('Administrator')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Permission' })).toHaveAttribute(
      'href',
      '/admin/permissions?sort=name',
    )
    expect(
      screen.queryByRole('button', { name: /new|delete/i }),
    ).not.toBeInTheDocument()
  })
  it('selects rows for export without exposing write actions', () => {
    render(<Permissions {...props} />)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select access.users.view' }))
    expect(screen.getByText('1 permission selected')).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'Export selected' }),
    ).toHaveAttribute(
      'data-bulk-export',
      '/admin/permissions/export?q=users&ids=1',
    )
  })
  it('shows the same empty state and clear filter link', () => {
    render(<Permissions {...props} rows={[]} />)
    expect(
      screen.getByText('No permissions match this view.'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Clear search and filters' }),
    ).toHaveAttribute('href', '/admin/permissions')
  })
  it('appends lazy rows inside the table and keeps selected rows', async () => {
    const fetcher = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          component: 'access/admin/Permissions',
          props: {
            rows: [{ ...props.rows[0], id: 2, key: '2', name: 'access.roles.view' }],
            pagination: {
              ...props.pagination,
              from: 2,
              to: 2,
              hasNext: false,
            },
          },
        }),
        {
          headers: {
            'X-Inertia': 'true',
            'Content-Type': 'application/json',
          },
        },
      ),
    )
    vi.stubGlobal('fetch', fetcher)
    const { container } = render(
      <Permissions
        {...props}
        pagination={{
          ...props.pagination,
          total: 2,
          count: 2,
          hasNext: true,
          nextUrl: '/admin/permissions?page=2',
        }}
      />,
    )
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select access.users.view' }))
    fireEvent.scroll(container.querySelector('.ui-data-region')!)
    await waitFor(() =>
      expect(screen.getByText('access.roles.view')).toBeInTheDocument(),
    )
    expect(screen.getByText('access.users.view')).toBeInTheDocument()
    expect(
      screen.getByRole('checkbox', { name: 'Select access.users.view' }),
    ).toBeChecked()
    expect(fetcher).toHaveBeenCalledTimes(1)
    expect(fetcher).toHaveBeenCalledWith('/admin/permissions?page=2', expect.objectContaining({headers: expect.objectContaining({'X-Inertia-Version':'asset-v1'})}))
  })
  it('keeps numbered navigation when lazy loading fails', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')))
    const { container } = render(
      <Permissions
        {...props}
        pagination={{
          ...props.pagination,
          total: 2,
          count: 2,
          hasNext: true,
          nextUrl: '/admin/permissions?page=2',
        }}
      />,
    )
    fireEvent.scroll(container.querySelector('.ui-data-region')!)
    await waitFor(() =>
      expect(container.querySelector('[aria-busy]')).toHaveAttribute(
        'aria-busy',
        'false',
      ),
    )
    expect(screen.getByRole('link', { name: 'Next' })).toHaveAttribute(
      'href',
      '/admin/permissions?page=2',
    )
  })

  it('has no serious or critical accessibility violations', async () => {
    const { container } = render(<Permissions {...props} />)
    const result = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    })
    expect(
      result.violations.filter(
        (v) => v.impact === 'serious' || v.impact === 'critical',
      ),
    ).toEqual([])
  })
})
