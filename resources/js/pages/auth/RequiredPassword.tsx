import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React from 'react'
import { Head, usePage } from '@inertiajs/react'
import { Button, Field, PageHeader } from '@core/components'
import { usePageForm } from '@core/lib/form'
import { useApp } from '@core/lib/app'
import type { SharedProps } from '@core/types/page'
import { AuthLayout } from '../../layouts/AuthLayout'
import type { RecoveryPage } from '../../types/generated'

/**
 * Replaces a temporary password that someone else set (PWD-01). Every other
 * page redirects here until the person chooses their own password.
 */
export default function RequiredPassword({ action, email }: RecoveryPage) {
  const { props } = usePage<SharedProps>()
  const product = useApp()
  const form = usePageForm({ password: '', password_confirmation: '' })
  const logout = usePageForm({})
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={t('access.choose_a_new_password')} />
      <PageHeader variant="auth" titleId="auth-title" title={t('access.choose_a_new_password')} description={t('access.you_must_choose_a_new_password',{name:product.name})} />
      <form
        className="ui-auth-form"
        method="post"
        action={action}
        noValidate
        aria-busy={form.processing}
        onSubmit={(event) => {
          event.preventDefault()
          form.submit('post', action, { onFinish: () => form.reset() })
        }}
      >
        <input type="hidden" name="_token" value={props.csrf_token} />
        {/* Lets a password manager store the new password for this account. */}
        <input type="hidden" name="username" autoComplete="username" value={email ?? ''} readOnly />
        <Field
          className="ui-auth-field"
          id="password"
          name="password"
          type="password"
          label={t('access.new_password')}
          help={t('access.new_password_rules')}
          autoComplete="new-password"
          minLength={8}
          maxLength={72}
          required
          value={form.data.password}
          onChange={(event) => form.setData('password', event.target.value)}
          error={props.errors?.password}
        />
        <Field
          className="ui-auth-field"
          id="password_confirmation"
          name="password_confirmation"
          type="password"
          label={t('access.confirm_password')}
          autoComplete="new-password"
          required
          value={form.data.password_confirmation}
          onChange={(event) => form.setData('password_confirmation', event.target.value)}
          error={props.errors?.password_confirmation}
        />
        <Button className="ui-auth-submit" emphasis="solid" type="submit" disabled={form.processing}>
          <span>{form.processing ? t('access.please_wait') : t('access.save_new_password')}</span>
        </Button>
      </form>
      <form
        className="ui-auth-switch"
        method="post"
        action={routes.logout.store.url()}
        onSubmit={(event) => {
          event.preventDefault()
          logout.submit('post', routes.logout.store.url())
        }}
      >
        <input type="hidden" name="_token" value={props.csrf_token} />
        <Button emphasis="ghost" type="submit" disabled={logout.processing}>
          <span>{t('access.sign_out')}</span>
        </Button>
      </form>
    </section>
  )
}
RequiredPassword.layout = (page: React.ReactNode) => <AuthLayout>{page}</AuthLayout>
