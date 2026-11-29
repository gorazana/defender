import React from 'react'
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent, within } from '@testing-library/react'
import Account from './Account'
import axe from 'axe-core'
import type { AccountPage } from '../../types/generated'
const { submit, reset } = vi.hoisted(() => ({
  submit: vi.fn(),
  reset: vi.fn(),
}))
vi.mock('@core/lib/form', () => ({
  usePageForm: () => ({
    data: { current_password: '', password: '', password_confirmation: '' },
    errors: {},
    processing: false,
    setData: vi.fn(),
    submit,
    reset,
  }),
}))
vi.mock('@inertiajs/react', () => ({
  Link: ({ children, href }: { children: React.ReactNode; href: string }) => (
    <a href={href}>{children}</a>
  ),
  usePage: () => ({ props: { csrf_token: 'test' } }),
}))
const props: AccountPage = {
  name: 'Alex',
  email: 'alex@example.test',
  member_since: '9 Nov 2026',
  roles: [{ name: 'Administrator', description: 'Administration' }],
  permissions: [
    {
      module: 'Access',
      permissions: [{ name: 'access.users.view', description: 'View users.' }],
    },
  ],
  permission_count: 1,
  can_view_dashboard: true,
  dashboard_url: '/dashboard',
  security: {
    email_verified: false,
    verification_url: '/account/verification',
    password_changed_at: '2026-11-01T10:00:00Z',
    last_sign_in_at: '',
    sessions: [
      { id: 'a', device: 'Firefox · Linux', address: '192.0.2.1', started_at: '2026-11-10T09:00:00Z', last_seen_at: '2026-11-10T09:00:00Z', current: true },
      { id: 'b', device: 'Safari · iOS', address: '192.0.2.2', started_at: '2026-11-09T09:00:00Z', last_seen_at: '2026-11-09T10:00:00Z', current: false, revoke_url: '/account/sessions/b/revoke' },
    ],
    history: [
      { id: 'c', device: '', address: '192.0.2.3', started_at: '2026-11-01T09:00:00Z', last_seen_at: '2026-11-01T09:00:00Z', ended_at: '2026-11-01T10:00:00Z', ended: 'revoked', current: false },
      { id: 'd', device: 'Chrome · Windows', address: '192.0.2.4', started_at: '2026-10-30T09:00:00Z', last_seen_at: '2026-10-30T09:30:00Z', ended_at: '2026-10-30T12:00:00Z', ended: 'expired', current: false },
    ],
    revoke_others_url: '/account/sessions/revoke-others',
    two_factor: false,
    two_factor_url: '/account/two-factor',
    two_factor_required: false,
  },
}
const open = (tab: string) => fireEvent.click(screen.getByRole('link', { name: tab }))
describe('Account', () => {
  it('shows the uploaded profile image and own-account management controls', () => {
    window.location.hash = ''
    const { container, rerender } = render(<Account {...props} avatar_url="/account/avatar/version" avatar_upload_url="/account/avatar" avatar_remove_url="/account/avatar/remove" />)
    expect(container.querySelector('.ui-profile-identity .ui-avatar img')).toHaveAttribute('src', '/account/avatar/version')
    expect(screen.getByLabelText('Profile image', { selector: 'input' })).toHaveAttribute('accept', 'image/png,image/jpeg')
    expect(screen.getByRole('button', { name: 'Remove image' })).toBeInTheDocument()
    rerender(<Account {...props} avatar_upload_url="/account/avatar" />)
    expect(container.querySelector('.ui-profile-identity .ui-avatar img')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Remove image' })).toBeNull()
  })

  it('splits the page into tabs and keeps long session lists short (UX-W2)', () => {
    window.location.hash = ''
    const many = Array.from({ length: 8 }, (_, i) => ({ id: `s${i}`, device: `Browser ${i}`, address: '192.0.2.9', started_at: '2026-11-10T09:00:00Z', last_seen_at: '2026-11-10T09:00:00Z', current: i === 0 }))
    render(<Account {...props} security={{ ...props.security, sessions: many }} />)
    expect(screen.getByRole('navigation', { name: 'Account sections' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Profile' })).toHaveAttribute('aria-current', 'page')
    expect(screen.getByText('1 role')).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Security' })).toBeNull()
    open('Sessions')
    expect(screen.getByText('Browser 4')).toBeInTheDocument()
    expect(screen.queryByText('Browser 5')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Show all 8 sessions' }))
    expect(screen.getByText('Browser 7')).toBeInTheDocument()
  })
  it('offers API links only when the optional capability supplies their URLs', () => {
    const { rerender } = render(<Account {...props} />)
    open('Security')
    expect(screen.queryByRole('link', { name: 'Manage personal API tokens' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'API reference' })).toBeNull()
    rerender(<Account {...props} security={{ ...props.security, personal_tokens_url: '/account/api-tokens', api_reference_url: '/api-reference' }} />)
    expect(screen.getByRole('link', { name: 'Manage personal API tokens' })).toHaveAttribute('href', '/account/api-tokens')
    expect(screen.getByRole('link', { name: 'API reference' })).toHaveAttribute('href', '/api-reference')
    rerender(<Account {...props} security={{ ...props.security, api_reference_url: '/api-reference' }} />)
    expect(screen.queryByRole('link', { name: 'Manage personal API tokens' })).toBeNull()
    expect(screen.getByRole('link', { name: 'API reference' })).toHaveAttribute('href', '/api-reference')
  })
  it('offers two-step verification and says when it is required', () => {
    const { rerender } = render(<Account {...props} />)
    open('Security')
    expect(screen.getByRole('link', { name: 'Set up two-step verification' })).toHaveAttribute('href', '/account/two-factor')
    expect(screen.queryByText(/required here/)).toBeNull()
    rerender(<Account {...props} security={{ ...props.security, two_factor_required: true }} />)
    expect(screen.getByText(/required here/)).toBeInTheDocument()
    rerender(<Account {...props} security={{ ...props.security, two_factor: true }} />)
    expect(screen.getByRole('link', { name: 'Manage two-step verification' })).toBeInTheDocument()
  })
  it('lists signed-in browsers and signs out the others', () => {
    render(<Account {...props} />)
    open('Sessions')
    expect(screen.getAllByText('This device').length).toBeGreaterThan(0)
    expect(screen.getByText('Safari · iOS')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Sign out everywhere else' }))
    expect(submit).toHaveBeenCalledWith('post', '/account/sessions/revoke-others')
    fireEvent.click(screen.getByRole('button', { name: 'Sign out Safari · iOS' }))
    expect(submit).toHaveBeenCalledWith('post', '/account/sessions/b/revoke')
    expect(screen.getByText('Signed out from another device')).toBeInTheDocument()
    // PERF-02: an entry idle past the session lifetime ends as expired.
    expect(screen.getByText('Expired after inactivity')).toBeInTheDocument()
  })
  it('shows the security overview and offers verification only when needed', () => {
    const { rerender } = render(<Account {...props} />)
    open('Security')
    expect(screen.getByRole('heading', { name: 'Security' })).toBeInTheDocument()
    const overview = screen.getByRole('region', { name: 'Security' })
    expect(within(overview).getByRole('link', { name: 'Change password' })).toHaveAttribute('href', '#password')
    const passwordRow = within(overview).getByText('Password').closest('div')!
    expect(within(passwordRow).getByRole('link', { name: 'Change password' })).toBeInTheDocument()
    expect(within(overview).getByRole('link', { name: 'Sessions' })).toHaveAttribute('href', '#sessions')
    const emailRow = within(overview).getByText('Email address').closest('div')!
    expect(within(emailRow).getByRole('button', { name: 'Send verification email' })).toBeInTheDocument()
    const mfaRow = within(overview).getByText('Two-step verification').closest('div')!
    expect(within(mfaRow).getByRole('link', { name: 'Set up two-step verification' })).toBeInTheDocument()
    expect(screen.getByText('Not verified')).toBeInTheDocument()
    expect(screen.getByText('Never signed in')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Send verification email' }))
    expect(submit).toHaveBeenCalledWith('post', '/account/verification')
    rerender(<Account {...props} security={{ ...props.security, email_verified: true, verification_url: undefined }} />)
    expect(screen.getByText('Verified')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Send verification email' })).toBeNull()
  })
  it('opens the existing sessions tab through its focusable anchor without submitting', () => {
    submit.mockClear()
    render(<Account {...props} />)
    open('Security')
    fireEvent.click(within(screen.getByRole('region', { name: 'Security' })).getByRole('link', { name: 'Sessions' }))
    const section = screen.getByRole('region', { name: 'Where you are signed in' })
    expect(section).toHaveAttribute('id', 'sessions')
    expect(section).toHaveAttribute('tabindex', '-1')
    expect(submit).not.toHaveBeenCalled()
  })
  it('shows only own profile and effective access with workspace navigation', () => {
    render(<Account {...props} dashboard_url="/workspace-start" />)
    expect(screen.getByText('Administrator')).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open workspace' }),
    ).toHaveAttribute('href', '/workspace-start')
    open('Access')
    expect(screen.getByText('access.users.view')).toBeInTheDocument()
    expect(Account.layout).toBeDefined()
  })
  it('posts password fields to the existing endpoint and clears them afterwards', () => {
    render(<Account {...props} />)
    open('Security')
    expect(screen.getByLabelText('New password')).toHaveValue('')
    fireEvent.submit(screen.getByLabelText('Current password').closest('form')!)
    expect(submit).toHaveBeenCalledWith(
      'post',
      '/account/password',
      expect.objectContaining({ onFinish: expect.any(Function) }),
    )
    submit.mock.calls.at(-1)![2].onFinish()
    expect(reset).toHaveBeenCalled()
  })
  it('does not invent profile editing or session management for an unprivileged account', () => {
    render(
      <Account
        {...props}
        roles={[]}
        permissions={[]}
        can_view_dashboard={false}
      />,
    )
    expect(
      screen.queryByRole('link', { name: 'Open workspace' }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(
        'No roles are assigned to your account yet. Your administrator can add them.',
      ),
    ).toBeInTheDocument()
    expect(screen.queryByText('Active sessions')).not.toBeInTheDocument()
  })
  it('keeps form labels accessible and unique', async () => {
    const { container } = render(<Account {...props} />)
    const ids = Array.from(
      container.querySelectorAll('[id]'),
      (node) => node.id,
    )
    expect(new Set(ids).size).toBe(ids.length)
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
