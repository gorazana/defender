import React from 'react'
import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest'
import { act, render, screen, fireEvent } from '@testing-library/react'
import { AuthForm } from './AuthForm'
import { AuthLayout } from '../layouts/AuthLayout'
import axe from 'axe-core'
import { fallback, syncI18n } from '@core/lib/messages'
import type { SharedProps } from '@core/types/page'
import en from '../../lang/en.json'
import fr from '../../lang/fr.json'
const { submit, page } = vi.hoisted(() => ({
  submit: vi.fn(),
  page: {
    csrf_token: 'test', errors: {} as Record<string, string>, old: {} as Record<string, unknown>, message: '',
    notice: null as SharedProps['notice'],
    sign_in_options: [{ label: 'Company identity', url: '/sso/begin/company' }, { label: 'Identity ' + 'UnbrokenProviderLabel'.repeat(5), url: '/sso/begin/long' }],
  },
}))
vi.mock('@inertiajs/react', () => ({
  Head: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  Link: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
  usePage: () => ({ props: page }),
  useForm: (initial: Record<string, string>) => {
    const [data, set] = React.useState(initial)
    return {
      data,
      setData: (key: string, value: string) =>
        set((previous) => ({ ...previous, [key]: value })),
      processing: false,
      errors: {},
      submit,
      reset: vi.fn(),
    }
  },
}))
beforeEach(() => {
  page.errors = {}
  page.old = {}
  page.message = ''
  page.notice = null
  submit.mockClear()
})
afterEach(() => {
  syncI18n(undefined)
  vi.unstubAllGlobals()
})
describe('AuthForm', () => {
  it('guards repeated plain navigation and restores links on pageshow while preserving modified clicks', () => {
    render(<AuthForm registration={false} />)
    const link = screen.getByRole('link', { name: 'Continue with Company identity' })
    link.setAttribute('href', '#provider')
    expect(fireEvent.click(link, { ctrlKey: true })).toBe(true)
    expect(link).not.toHaveAttribute('aria-busy', 'true')
    expect(fireEvent.click(link)).toBe(true)
    expect(link).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByRole('status', { name: 'External sign-in' })).toHaveTextContent('Signing in')
    expect(fireEvent.click(link)).toBe(false)
    expect(fireEvent.click(link, { metaKey: true })).toBe(true)
    act(() => window.dispatchEvent(new Event('pageshow')))
    expect(link).not.toHaveAttribute('aria-busy', 'true')
    expect(fireEvent.click(link)).toBe(true)
  })
  it('retains the full long provider label in the scoped wrapping link', () => {
    render(<AuthForm registration={false} />)
    const label = 'Continue with Identity ' + 'UnbrokenProviderLabel'.repeat(5)
    const link = screen.getByRole('link', { name: label })
    expect(link.textContent).toBe(label)
    expect(link).toHaveClass('ui-auth-sso-link')
    expect(link).toHaveAttribute('href', '/sso/begin/long')
  })
  it('uses normal navigation for the host-scoped external sign-in option', () => {
    render(<AuthForm registration={false} />)
    expect(screen.getByRole('link', { name: 'Continue with Company identity' })).toHaveAttribute('href', '/sso/begin/company')
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
  })
  it('does not advertise public registration unless explicitly enabled', () => {
    render(<AuthForm registration={false} />)
    expect(screen.queryByRole('link', { name: /Create an account/ })).not.toBeInTheDocument()
  })
  for (const locale of ['en', 'fr'] as const) {
    const copy = locale === 'fr' ? fr : en
    const language = () => syncI18n({
      ...fallback, locale,
      messages: Object.fromEntries(Object.entries(copy).map(([key, value]) => ['access.' + key, value])),
    })

    it.each([false, true])('uses eye roles and localized reveal controls without changing the secret in ' + locale + ' with registration=%s', (registration) => {
      language()
      render(<AuthForm registration={registration} />)
      const fields = registration
        ? [{ label: copy.password, show: copy.show_password, hide: copy.hide_password }, { label: copy.confirm_password, show: copy.show_password_confirmation, hide: copy.hide_password_confirmation }]
        : [{ label: copy.password, show: copy.show_password, hide: copy.hide_password }]
      for (const field of fields) {
        const input = screen.getByLabelText(field.label)
        fireEvent.change(input, { target: { value: 'synthetic-private-value' } })
        const reveal = screen.getByRole('button', { name: field.show })
        expect(reveal).toHaveAttribute('aria-pressed', 'false')
        expect(reveal).toHaveAttribute('data-tip', field.show)
        expect(reveal.querySelector('[data-glyph="eye"]')).toHaveAttribute('aria-hidden', 'true')
        fireEvent.click(reveal)
        expect(input).toHaveAttribute('type', 'text')
        expect(input).toHaveValue('synthetic-private-value')
        expect(reveal).toHaveAccessibleName(field.hide)
        expect(reveal).toHaveAttribute('aria-pressed', 'true')
        expect(reveal).toHaveAttribute('data-tip', field.hide)
        expect(reveal.querySelector('[data-glyph="eye-off"]')).toHaveAttribute('aria-hidden', 'true')
        fireEvent.click(reveal)
        expect(input).toHaveAttribute('type', 'password')
        expect(input).toHaveValue('synthetic-private-value')
      }
      expect(submit).not.toHaveBeenCalled()
    })

    it('shows compact general feedback below submit and focuses it in ' + locale, () => {
      language()
      page.message = copy.please_check_the_highlighted_fields
      page.old = { email: 'reader@example.test' }
      render(<AuthForm registration={false} />)
      const feedback = screen.getByRole('alert')
      const submitButton = screen.getByRole('button', { name: copy.sign_in })
      expect(feedback.tagName).toBe('P')
      expect(feedback).not.toHaveClass('ui-alert')
      expect(feedback.closest('form')).toBe(submitButton.closest('form'))
      expect(submitButton.compareDocumentPosition(feedback) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
      expect(feedback).toHaveFocus()
      expect(screen.getByLabelText(copy.email_address)).toHaveValue('reader@example.test')
      expect(screen.getByLabelText(copy.password)).toHaveValue('')
    })
  }

  it('keeps field error focus and the secure-context notice alongside compact form feedback', () => {
    vi.stubGlobal('isSecureContext', false)
    page.message = 'Check the supplied details.'
    page.errors = { email: 'Use a valid email address.' }
    render(<AuthLayout inlineFeedback><AuthForm registration={false} /></AuthLayout>)
    const email = screen.getByLabelText('Email address')
    expect(email).toHaveAttribute('aria-invalid', 'true')
    expect(email).toHaveAccessibleDescription('Use a valid email address.')
    expect(email).toHaveFocus()
    expect(screen.getByText(page.message)).toHaveAttribute('role', 'alert')
    const secureNotice = document.querySelector('.ui-auth-notice')
    expect(secureNotice).toHaveAttribute('role', 'alert')
    expect(secureNotice).toHaveClass('ui-callout')
  })

  it('retains one-time notices as compact status text below submit', () => {
    page.notice = { id: 'synthetic-notice', message: 'Your password has been reset.', tone: 'success' }
    render(<AuthLayout inlineFeedback><AuthForm registration={false} /></AuthLayout>)
    const notice = screen.getByText(page.notice.message)
    const submitButton = screen.getByRole('button', { name: 'Sign in' })
    expect(notice.tagName).toBe('P')
    expect(notice).toHaveAttribute('role', 'status')
    expect(notice).not.toHaveClass('ui-alert')
    expect(submitButton.compareDocumentPosition(notice) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
  it('validates required fields and focuses the first error without submitting', () => {
    submit.mockClear()
    render(<AuthForm registration />)
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }))
    expect(screen.getByText('Enter your full name.')).toBeVisible()
    expect(screen.getByLabelText('Full name')).toHaveFocus()
    expect(submit).not.toHaveBeenCalled()
  })
  it('preserves registration autofill semantics and checks confirmation', () => {
    render(<AuthForm registration />)
    fireEvent.change(screen.getByLabelText('Full name'), {
      target: { value: 'Alex' },
    })
    fireEvent.change(screen.getByLabelText('Email address'), {
      target: { value: 'alex@example.test' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'long-password' },
    })
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: 'different' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }))
    expect(
      screen.getByText(
        'The passwords don’t match. Enter the same password in both fields.',
      ),
    ).toBeVisible()
    expect(screen.getByLabelText('Password')).toHaveAttribute(
      'autocomplete',
      'new-password',
    )
  })
  it('submits valid login through the existing route', () => {
    submit.mockClear()
    render(<AuthForm registration={false} />)
    fireEvent.change(screen.getByLabelText('Email address'), {
      target: { value: 'alex@example.test' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'long-password' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(submit).toHaveBeenCalledWith(
      'post',
      '/login',
      expect.objectContaining({ onFinish: expect.any(Function) }),
    )
  })
  it('enforces the UTF-8 password byte limit before registration', () => {
    render(<AuthForm registration />)
    fireEvent.change(screen.getByLabelText('Full name'), {
      target: { value: 'Alex' },
    })
    fireEvent.change(screen.getByLabelText('Email address'), {
      target: { value: 'alex@example.test' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: '😀'.repeat(19) },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }))
    expect(
      screen.getByText('Use a shorter password (maximum 72 bytes).'),
    ).toBeVisible()
    expect(screen.getByLabelText('Password')).toHaveAttribute(
      'aria-describedby',
      'password-error password-hint',
    )
  })
  it('restores workspace chrome on leaving auth and has no serious accessibility violations', async () => {
    document.body.classList.add('ui-ws')
    const { container, unmount } = render(
      <AuthLayout>
        <AuthForm registration={false} />
      </AuthLayout>,
    )
    expect(document.body).not.toHaveClass('ui-ws')
    expect(screen.getByRole('main')).toHaveAttribute('id', 'auth-main')
    const result = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    })
    expect(
      result.violations.filter(
        (v) => v.impact === 'serious' || v.impact === 'critical',
      ),
    ).toEqual([])
    unmount()
    expect(document.body).toHaveClass('ui-ws')
    document.body.classList.remove('ui-ws')
  })
})
