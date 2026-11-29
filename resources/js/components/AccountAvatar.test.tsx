import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { AccountAvatar } from './AccountAvatar'

const { submit } = vi.hoisted(() => ({ submit: vi.fn() }))
vi.mock('@inertiajs/react', () => ({ usePage: () => ({ props: {} }), Link: () => null }))
vi.mock('@core/lib/form', async () => {
  const { useState } = await import('react')
  return {
    usePageForm(initial: Record<string, File | null>) {
      const [data, setData] = useState(initial)
      return { data, errors: {}, processing: false, reset: vi.fn(), setData: (key: string, value: File | null) => setData((previous) => ({ ...previous, [key]: value })),
        submit: (method: string, url: string, options?: unknown) => submit(data, method, url, options) }
    },
  }
})

it('uploads a selected file as multipart and removes the own-account image separately', () => {
  submit.mockClear()
  render(<AccountAvatar uploadURL="/account/avatar" removeURL="/account/avatar/remove" />)
  const save = screen.getByRole('button', { name: 'Upload image' })
  expect(save).toBeDisabled()
  const file = new File(['image'], 'avatar.png', { type: 'image/png' })
  const input = screen.getByLabelText('Profile image', { selector: 'input' })
  expect(input).toHaveAttribute('accept', 'image/png,image/jpeg')
  fireEvent.change(input, { target: { files: [file] } })
  expect(save).toBeEnabled()
  fireEvent.click(save)
  expect(submit).toHaveBeenCalledWith({ avatar: file }, 'post', '/account/avatar', expect.objectContaining({ forceFormData: true }))
  fireEvent.click(screen.getByRole('button', { name: 'Remove image' }))
  expect(submit).toHaveBeenLastCalledWith({}, 'post', '/account/avatar/remove', undefined)
})
