import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ConfirmProvider } from '@core/components'
import { setToken } from '@core/lib/csrf'
import { ExternalLinks } from './ExternalLinks'
vi.mock('@inertiajs/react', () => ({ router: { on: () => () => {} } }))
const row = { provider_id: 'company', provider_label: 'Company identity', subject: '<subject>', created_at: '' }
afterEach(() => vi.unstubAllGlobals())
describe('external identity links', () => {
  it('shows authorized admin links as escaped read-only text', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({ data: [row] }) }))
    render(<ConfirmProvider><ExternalLinks url="/api/admin/users/9007199254740993/external-identities" /></ConfirmProvider>)
    expect(await screen.findByText('<subject>')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Remove link/ })).toBeNull()
  })
  it('confirms own removal, sends CSRF and refreshes after JSON 204', async () => {
    setToken('csrf-test')
    const fetch = vi.fn().mockResolvedValueOnce({ ok: true, json: async () => ({ data: [row] }) }).mockResolvedValueOnce({ ok: true, status: 204 }).mockResolvedValueOnce({ ok: true, json: async () => ({ data: [] }) })
    vi.stubGlobal('fetch', fetch)
    render(<ConfirmProvider><ExternalLinks url="/api/account/external-identities" own /></ConfirmProvider>)
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link: Company identity' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link' }))
    expect(await screen.findByText('No linked identities.')).toBeInTheDocument()
    expect(fetch.mock.calls[1]).toEqual(['/api/account/external-identities', expect.objectContaining({ method: 'DELETE', headers: expect.objectContaining({ 'X-CSRF-TOKEN': 'csrf-test' }), body: JSON.stringify({ provider_id: 'company', subject: '<subject>' }) })])
  })
  it('keeps the rows visible and marks the list busy while it reloads after an unlink (PERF-F10c)', async () => {
    let reload!: (value: unknown) => void
    const fetch = vi.fn().mockResolvedValueOnce({ ok: true, json: async () => ({ data: [row] }) }).mockResolvedValueOnce({ ok: true, status: 204 })
      .mockImplementationOnce(() => new Promise(done => { reload = done }))
    vi.stubGlobal('fetch', fetch)
    render(<ConfirmProvider><ExternalLinks url="/api/account/external-identities" own /></ConfirmProvider>)
    expect(screen.getByRole('status')).toHaveTextContent('Loading')
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link: Company identity' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link' }))
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(3))
    expect(screen.getByText('Company identity')).toBeInTheDocument()
    expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByRole('status')).toHaveTextContent('Loading')
    reload({ ok: true, json: async () => ({ data: [] }) })
    expect(await screen.findByText('No linked identities.')).toBeInTheDocument()
  })
  it('keeps links visible on a required-policy conflict', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: true, json: async () => ({ data: [row] }) }).mockResolvedValueOnce({ ok: false, status: 409 }))
    render(<ConfirmProvider><ExternalLinks url="/api/account/external-identities" own /></ConfirmProvider>)
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link: Company identity' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Remove link' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Keep at least one linked identity'))
    expect(screen.getByText('Company identity')).toBeInTheDocument()
  })
})
