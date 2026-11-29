import { t } from '@core/lib/i18n'
import React from 'react'
import { Head, usePage } from '@inertiajs/react'
import { Button, Field, PageHeader, Callout } from '@core/components'
import { usePageForm } from '@core/lib/form'
import { useApp } from '@core/lib/app'
import type { SharedProps } from '@core/types/page'
import { AuthLayout } from '../../layouts/AuthLayout'
import type { RecoveryPage } from '../../types/generated'

/** Accepts an invitation: the invited person chooses a password. */
export default function AcceptInvitation({ action, valid, name, email }: RecoveryPage) {
  const product = useApp()
  const { props } = usePage<SharedProps>()
  const form = usePageForm({ password: '', password_confirmation: '' })
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={t('access.accept_your_invitation')} />
      <PageHeader variant="auth" titleId="auth-title" title={t('access.accept_your_invitation')} description={valid?t('access.welcome_name_choose_a_password',{name:name||'',email:email||''}):t('access.this_invitation_is_invalid_or_has_expired')} kicker={t('access.your_name_account',{name:product.name})} />
      {props.message && (
        <Callout tone="danger" className="ui-auth-feedback" message={props.message} />
      )}
      {valid ? (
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
          <Field
            className="ui-auth-field"
            id="password"
            name="password"
            type="password"
            label={t('access.password')}
            autoComplete="new-password"
            minLength={8}
            required
            help={t('access.use_at_least_8_characters')}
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
            <span>{form.processing ? t('access.please_wait') : t('access.create_my_account')}</span>
          </Button>
        </form>
      ) : (
        <p className="ui-auth-switch">{t('access.ask_for_a_new_invitation')}</p>
      )}
    </section>
  )
}
AcceptInvitation.layout = (page: React.ReactNode) => <AuthLayout>{page}</AuthLayout>
