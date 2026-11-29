import { Panel, RecordList } from "@core/components"
import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React from 'react'
import { usePage } from '@inertiajs/react'
import { Button, Callout, Field, PageHeader, Stepper } from '@core/components'
import { WorkspaceLayout } from '@core/layouts/WorkspaceLayout'
import { usePageForm } from '@core/lib/form'
import type { SharedProps } from '@core/types/page'
import { ExternalSignInLinks } from '../../components/ExternalSignInLinks'
import { QRCode } from '../../components/QRCode'
import type { TwoFactorPage } from '../../types/generated'

const order = ['password', 'scan', 'codes'] as const

/** Two-step verification: confirm the password, scan and confirm a code,
 *  keep the recovery codes; then manage codes or turn it off. */
export default function TwoFactor(props: TwoFactorPage) {
  const { csrf_token, errors } = usePage<SharedProps>().props
  const start = usePageForm({ current_password: '' })
  const confirm = usePageForm({ code: '' })
  const codes = usePageForm({ current_password: '' })
  const disable = usePageForm({ current_password: '' })
  const external = props.step === 'external' || props.step === 'reauthenticate'
  const current = external ? 0 : order.indexOf(props.step as (typeof order)[number])
  const passwordField = (form: typeof start, id: string) => (
    <Field
      id={id}
      name="current_password"
      type="password"
      label={t('access.current_password')}
      autoComplete="current-password"
      required
      value={form.data.current_password}
      onChange={(event) => form.setData('current_password', event.target.value)}
      error={errors?.current_password}
    />
  )
  return (
    <div className="ui-ws-page">
      <PageHeader glyph="lock" kicker={t('access.security')} title={t('access.two_step_verification')}
        description={t('access.a_code_from_your_phone_as_well')} />
      {props.required && (
        <Callout tone="warning" message={t('access.two_step_verification_is_required_before')} />
      )}
      {props.step !== 'manage' && (
        <Stepper
          label={t('access.two_step_verification')}
          steps={[t(external ? 'access.confirm_sso_sign_in' : 'access.confirm_your_password'), t('access.scan_the_code'), t('access.keep_your_recovery_codes')].map((label, index) => ({
            label,
            state: index < current ? 'done' : index === current ? 'current' : 'todo',
          }))}
        />
      )}
      <Panel aria-labelledby="step-title">
        {external && (
          <div className="ui-form">
            <h2 id="step-title">{t('access.confirm_sso_sign_in')}</h2>
            <p>{t(props.step === 'external' ? 'access.sso_enrolment_ready' : 'access.sso_enrolment_expired')}</p>
            {errors?.current_password && <Callout tone="danger" role="alert" message={errors.current_password} />}
            {props.step === 'external' ? (
              <form data-ui-guide="access.mfa.enrol" method="post" action={routes.account_two_factor.start.url()} onSubmit={(event) => {
                event.preventDefault()
                if (!start.processing) start.submit('post', routes.account_two_factor.start.url(), { onFinish: () => start.reset() })
              }}>
                <input type="hidden" name="_token" value={csrf_token} />
                <Button label={t('access.continue')} type="submit" emphasis="solid" isBusy={start.processing} busy={t('access.please_wait')} />
              </form>
            ) : (
              <div className="ui-form">
                <ExternalSignInLinks options={props.sign_in_options ?? []} />
                <Button href={routes.account.show.url()} label={t('access.back_to_account')} emphasis="ghost" />
              </div>
            )}
          </div>
        )}
        {props.step === 'password' && (
          <form data-ui-guide="access.mfa.enrol"
            className="ui-form"
            method="post"
            action={routes.account_two_factor.start.url()}
            onSubmit={(event) => {
              event.preventDefault()
              start.submit('post', routes.account_two_factor.start.url(), { onFinish: () => start.reset() })
            }}
          >
            <h2 id="step-title">{t('access.confirm_your_password')}</h2>
            <input type="hidden" name="_token" value={csrf_token} />
            {passwordField(start, 'start_password')}
            <Button label={t('access.continue')} type="submit" emphasis="solid" isBusy={start.processing} busy={t('access.please_wait')} />
          </form>
        )}
        {props.step === 'scan' && (
          <form data-ui-guide="access.mfa.confirm"
            className="ui-form"
            method="post"
            action={routes.account_two_factor.confirm.url()}
            onSubmit={(event) => {
              event.preventDefault()
              confirm.submit('post', routes.account_two_factor.confirm.url(), { onFinish: () => confirm.reset() })
            }}
          >
            <h2 id="step-title">{t('access.scan_the_code')}</h2>
            <p>{t('access.scan_this_code_with_an_authenticator_app')}</p>
            <QRCode rows={props.qr} />
            <p>
              {t('access.or_enter_this_key')} <code className="ui-secret">{props.secret}</code>
            </p>
            <input type="hidden" name="_token" value={csrf_token} />
            <Field
              id="code"
              name="code"
              label={t('access.code_from_the_app')}
              autoComplete="one-time-code"
              inputMode="numeric"
              maxLength={6}
              required
              value={confirm.data.code}
              onChange={(event) => confirm.setData('code', event.target.value)}
              error={errors?.code}
            />
            <Button label={t('access.turn_on')} type="submit" emphasis="solid" isBusy={confirm.processing} busy={t('access.please_wait')} />
          </form>
        )}
        {props.step === 'codes' && (
          <div data-ui-guide="access.mfa.codes" className="ui-form">
            <h2 id="step-title">{t('access.keep_your_recovery_codes')}</h2>
            <p>{t('access.each_recovery_code_works_once')}</p>
            <RecordList className="ui-recovery-codes" aria-label={t('access.recovery_codes')} rows={props.codes} rowKey={code=>code} renderRow={code=><code>{code}</code>}/>
            <Callout tone="warning" message={t('access.these_codes_are_shown_once')} />
            <Button label={t('access.done')} href={routes.account.show.url({}, { hash: 'security' })} emphasis="solid" />
          </div>
        )}
        {props.step === 'manage' && (
          <div className="ui-form">
            <h2 id="step-title">{t('access.two_step_verification_is_on')}</h2>
            <p>{t('access.recovery_codes_left', { count: props.codes_left })}</p>
            <form
              method="post"
              action={routes.account_two_factor.recovery_codes.url()}
              onSubmit={(event) => {
                event.preventDefault()
                codes.submit('post', routes.account_two_factor.recovery_codes.url(), { onFinish: () => codes.reset() })
              }}
            >
              <h3 className="ui-subheading">{t('access.new_recovery_codes')}</h3>
              <input type="hidden" name="_token" value={csrf_token} />
              {passwordField(codes, 'codes_password')}
              <Button label={t('access.replace_recovery_codes')} type="submit" emphasis="secondary" isBusy={codes.processing} busy={t('access.please_wait')} />
            </form>
            {!props.required && (
              <form
                method="post"
                action={routes.account_two_factor.disable.url()}
                onSubmit={(event) => {
                  event.preventDefault()
                  disable.submit('post', routes.account_two_factor.disable.url(), { onFinish: () => disable.reset() })
                }}
              >
                <h3 className="ui-subheading">{t('access.turn_off')}</h3>
                <input type="hidden" name="_token" value={csrf_token} />
                {passwordField(disable, 'disable_password')}
                <Button label={t('access.turn_off_two_step_verification')} type="submit" emphasis="ghost" isBusy={disable.processing} busy={t('access.please_wait')} />
              </form>
            )}
          </div>
        )}
      </Panel>
    </div>
  )
}
TwoFactor.layout = (page: React.ReactNode) => <WorkspaceLayout>{page}</WorkspaceLayout>
