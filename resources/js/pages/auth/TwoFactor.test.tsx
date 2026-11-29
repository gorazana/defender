import React from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import TwoFactor from './TwoFactor'
import type { TwoFactorPage } from '../../types/generated'

import { fallback, syncI18n } from '@core/lib/messages'
import en from '../../../lang/en.json'
import fr from '../../../lang/fr.json'
const { submit, state } = vi.hoisted(() => ({ submit: vi.fn(), state: { errors: {} as Record<string, string>, processing: false } }))
afterEach(() => { state.errors = {}; state.processing = false; submit.mockClear(); syncI18n(null) })
vi.mock('@core/lib/form', () => ({
  usePageForm: (data: Record<string, unknown>) => ({ data, processing: state.processing, setData: vi.fn(), submit, reset: vi.fn() }),
}))
vi.mock('@inertiajs/react', () => ({
  Link: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
  usePage: () => ({ props: { csrf_token: 'test', errors: state.errors } }),
}))
vi.mock('@core/layouts/WorkspaceLayout', () => ({ WorkspaceLayout: ({ children }: { children: React.ReactNode }) => <>{children}</> }))

const base: TwoFactorPage = { step: 'password', required: false, qr: [], secret: '', codes: [], codes_left: 0 }

describe('TwoFactor', () => {
  it('walks through password, scan and codes', () => {
    const { rerender, container } = render(<TwoFactor {...base} />)
    expect(screen.getByRole('list', { name: 'Two-step verification' })).toBeInTheDocument()
    fireEvent.submit(screen.getByLabelText('Current password').closest('form')!)
    expect(submit).toHaveBeenCalledWith('post', '/account/two-factor/start', expect.anything())
    rerender(<TwoFactor {...base} step="scan" secret="JBSWY3DPEHPK3PXP" qr={['101', '010', '101']} />)
    expect(screen.getByRole('img', { name: 'QR code for your authenticator app' })).toBeInTheDocument()
    expect(container.querySelectorAll('.ui-qr-dark')).toHaveLength(5)
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    fireEvent.submit(screen.getByLabelText('Code from the app').closest('form')!)
    expect(submit).toHaveBeenCalledWith('post', '/account/two-factor/confirm', expect.anything())
    rerender(<TwoFactor {...base} step="codes" codes={['abcde-fghjk', 'mnpqr-stuvw']} />)
    expect(screen.getByRole('list', { name: 'Recovery codes' }).querySelectorAll('li')).toHaveLength(2)
  })
  it('manages codes and hides turning off when it is required', () => {
    const { rerender } = render(<TwoFactor {...base} step="manage" codes_left={7} />)
    expect(screen.getByText('Recovery codes left: 7.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Turn off two-step verification' })).toBeInTheDocument()
    rerender(<TwoFactor {...base} step="manage" codes_left={7} required />)
    expect(screen.queryByRole('button', { name: 'Turn off two-step verification' })).toBeNull()
  })
  it('offers initial SSO enrollment without requesting an impossible local password', () => {
    const { rerender } = render(<TwoFactor {...base} step="external" required />)
    expect(screen.queryByLabelText('Current password')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(submit).toHaveBeenCalledWith('post', '/account/two-factor/start', expect.anything())
    rerender(<TwoFactor {...base} step="reauthenticate" sign_in_options={[{ label: 'Company identity', url: '/sso/begin/company' }]} />)
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expect(screen.getByRole('link', { name: 'Continue with Company identity' })).toHaveAttribute('href', '/sso/begin/company')
    expect(screen.getByText(/Sign in with your SSO provider again/)).toBeInTheDocument()
  })

  it.each([['en', en], ['fr', fr]] as const)('explains expired authorization and retains full provider labels in %s', (locale, text) => {
    syncI18n({ ...fallback, locale, messages: Object.fromEntries(Object.entries(text).map(([key, value]) => ['access.' + key, value])) })
    state.errors = { current_password: text.sso_enrolment_expired }
    const label = 'Identité ' + 'LongProviderName'.repeat(7)
    render(<TwoFactor {...base} step="reauthenticate" sign_in_options={[{ label, url: '/sso/begin/company' }]} />)
    expect(screen.getByRole('alert')).toHaveTextContent(text.sso_enrolment_expired)
    const link = screen.getByRole('link', { name: text.continue_with.replace('{label}', label) })
    expect(link).toHaveClass('ui-auth-sso-link')
    expect(link.textContent).toContain(label)
    expect(screen.queryByLabelText(text.current_password)).toBeNull()
  })
  it('prevents duplicate initial enrollment submission while processing', () => {
    state.processing = true
    const { container } = render(<TwoFactor {...base} step="external" />)
    fireEvent.submit(container.querySelector('form')!)
    expect(submit).not.toHaveBeenCalled()
  })

})
