import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React from 'react'
import { Link, Head, usePage } from '@inertiajs/react'
import { Button, Field, PageHeader } from '@core/components'
import { usePageForm } from '@core/lib/form'
import type { SharedProps } from '@core/types/page'
import { AuthLayout } from '../../layouts/AuthLayout'
import type { RecoveryPage } from '../../types/generated'

/** Chooses a new password with a single-use link. */
export default function ResetPassword({ action, valid }: RecoveryPage) {
  const { props } = usePage<SharedProps>()
  const form = usePageForm({ password: '', password_confirmation: '' })
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={t('access.choose_a_new_password')} />
      <PageHeader variant="auth" titleId="auth-title" title={t('access.choose_a_new_password')} description={valid?t('access.use_at_least_8_characters_that'):t('access.this_link_is_invalid_or_has_expired')} />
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
            label={t('access.new_password')}
            autoComplete="new-password"
            minLength={8}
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
      ) : (
        <p className="ui-auth-switch">
          <Link href={routes.password_recovery.create.url()}>{t('access.request_a_new_link')}</Link>
        </p>
      )}
      <p className="ui-auth-switch">
        <Link href={routes.login.show.url()}>{t('access.back_to_sign_in')}</Link>
      </p>
    </section>
  )
}
ResetPassword.layout = (page: React.ReactNode) => <AuthLayout>{page}</AuthLayout>
