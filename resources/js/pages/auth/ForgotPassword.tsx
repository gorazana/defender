import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React from 'react'
import { Link, Head, usePage } from '@inertiajs/react'
import { Button, Field, PageHeader, Callout } from '@core/components'
import { usePageForm } from '@core/lib/form'
import type { SharedProps } from '@core/types/page'
import { AuthLayout } from '../../layouts/AuthLayout'
import type { RecoveryPage } from '../../types/generated'

/** Asks for an address; the answer is the same whether it has an account. */
export default function ForgotPassword({ action }: RecoveryPage) {
  const { props } = usePage<SharedProps>()
  const form = usePageForm({ email: '' })
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={t('access.reset_your_password')} />
      <PageHeader variant="auth" titleId="auth-title" title={t('access.reset_your_password')} description={t('access.enter_the_email_address_you_sign_in_with')} />
      {props.message && (
        <Callout tone="danger" className="ui-auth-feedback" message={props.message} />
      )}
      <form
        className="ui-auth-form"
        method="post"
        action={action}
        noValidate
        aria-busy={form.processing}
        onSubmit={(event) => {
          event.preventDefault()
          form.submit('post', action)
        }}
      >
        <input type="hidden" name="_token" value={props.csrf_token} />
        <Field
          className="ui-auth-field"
          id="email"
          name="email"
          type="email"
          label={t('access.email_address')}
          autoComplete="email"
          inputMode="email"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={255}
          required
          value={form.data.email}
          onChange={(event) => form.setData('email', event.target.value)}
          error={props.errors?.email}
        />
        <Button className="ui-auth-submit" emphasis="solid" type="submit" disabled={form.processing}>
          <span>{form.processing ? t('access.please_wait') : t('access.send_reset_link')}</span>
        </Button>
      </form>
      <p className="ui-auth-switch">
        <Link href={routes.login.show.url()}>{t('access.back_to_sign_in')}</Link>
      </p>
    </section>
  )
}
ForgotPassword.layout = (page: React.ReactNode) => <AuthLayout>{page}</AuthLayout>
