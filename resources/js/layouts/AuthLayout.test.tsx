import { afterEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SecureContextNotice } from './AuthLayout'

const original = Object.getOwnPropertyDescriptor(window, 'isSecureContext')

function secure(value: boolean) {
  Object.defineProperty(window, 'isSecureContext', { configurable: true, value })
}

afterEach(() => {
  if (original) Object.defineProperty(window, 'isSecureContext', original)
  else delete (window as { isSecureContext?: boolean }).isSecureContext
})

describe('SecureContextNotice', () => {
  it('explains why sign-in cannot complete outside a secure context', () => {
    secure(false)
    render(<SecureContextNotice />)
    const alert = screen.getByRole('alert')
    expect(alert).toHaveAttribute('data-tone', 'warning')
    expect(alert.textContent).toMatch(/secure_context_required|secure connection/)
  })

  it('stays hidden over HTTPS or on localhost', () => {
    secure(true)
    render(<SecureContextNotice />)
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
