import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React from 'react'
import { Link, Head, usePage } from '@inertiajs/react'
import { Button, Field, PageHeader, Callout } from '@core/components'
import { usePageForm } from '@core/lib/form'
import type { SharedProps } from '@core/types/page'
import { AuthLayout } from '../../layouts/AuthLayout'
import type { TwoFactorChallengePage } from '../../types/generated'

/** The second sign-in step: an authenticator code or a recovery code. */
export default function TwoFactorChallenge({ action }: TwoFactorChallengePage) {
  const { props } = usePage<SharedProps>()
  const form = usePageForm({ code: '' })
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={t('access.two_step_verification')} />
      <PageHeader variant="auth" titleId="auth-title" title={t('access.two_step_verification')} description={t('access.enter_the_code_from_your_app')} />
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
          form.submit('post', action, { onFinish: () => form.reset() })
        }}
      >
        <input type="hidden" name="_token" value={props.csrf_token} />
        <Field
          className="ui-auth-field"
          id="code"
          name="code"
          label={t('access.code')}
          autoComplete="one-time-code"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={20}
          required
          help={t('access.or_a_recovery_code')}
          value={form.data.code}
          onChange={(event) => form.setData('code', event.target.value)}
          error={props.errors?.code}
        />
        <Button className="ui-auth-submit" emphasis="solid" type="submit" disabled={form.processing}>
          <span>{form.processing ? t('access.please_wait') : t('access.continue')}</span>
        </Button>
      </form>
      <p className="ui-auth-switch">
        <Link href={routes.login.show.url()}>{t('access.back_to_sign_in')}</Link>
      </p>
    </section>
  )
}
TwoFactorChallenge.layout = (page: React.ReactNode) => <AuthLayout>{page}</AuthLayout>
