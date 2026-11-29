import routes from '../routes.generated'
import { ExternalSignInLinks } from './ExternalSignInLinks'
import { t } from '@core/lib/i18n'
import React, { useEffect, useRef, useState } from 'react'
import { Link, Head, usePage } from '@inertiajs/react'
import { AuthFeedback, Button, Field, PageHeader, PasswordField } from '@core/components'
import { usePageForm } from '@core/lib/form'
import type { SharedProps } from '@core/types/page'
import type { AuthPage } from '../types/generated'
import { useApp } from '@core/lib/app'

type AuthData = {
  email: string
  password: string
  name?: string
  password_confirmation?: string
}
// Port of auth.js: validation enhances, never replaces server validation.
function fieldError(
  input: HTMLInputElement,
  form: HTMLFormElement,
  registration: boolean,
) {
  const secret =
    input.name === 'password' || input.name === 'password_confirmation'
  const value = secret ? input.value : input.value.trim()
  if (!value)
    return (
      (
        {
          name: t('access.enter_your_full_name'),
          email: t('access.enter_your_email_address'),
          password: t('access.enter_your_password'),
          password_confirmation: t('access.enter_your_password_again'),
        } as Record<string, string>
      )[input.name] || t('access.complete_this_field')
    )
  if (input.type === 'email' && input.validity.typeMismatch)
    return t('access.enter_a_valid_email_address')
  if (input.maxLength > 0 && Array.from(value).length > input.maxLength)
    return t('access.use_no_more_than_maxlength_characters', { maxLength: input.maxLength })
  if (registration && input.name === 'password') {
    if (Array.from(value).length < 8) return t('access.use_at_least_8_characters')
    if (new TextEncoder().encode(value).length > 72)
      return t('access.use_a_shorter_password_maximum_72')
  }
  if (
    input.name === 'password_confirmation' &&
    value !== (form.elements.namedItem('password') as HTMLInputElement).value
  )
    return t('access.the_passwords_dont_match_enter_the')
  return ''
}
export function AuthForm({ registration }: { registration: boolean }) {
  const product = useApp()
  const { props } = usePage<SharedProps & AuthPage>()
  const form = usePageForm<AuthData>(
    registration
      ? { name: '', email: '', password: '', password_confirmation: '' }
      : { email: '', password: '' },
  )
  const [errors, setErrors] = useState<Record<string, string>>(
    props.errors || {},
  )
  const [feedback, setFeedback] = useState(props.message || '')
  const [revealed, setRevealed] = useState<Record<string, boolean>>({})
  const formRef = useRef<HTMLFormElement>(null)
  const feedbackRef = useRef<HTMLParagraphElement>(null)
  const serverErrors = JSON.stringify(props.errors || {})
  useEffect(() => {
    setErrors(JSON.parse(serverErrors))
    setFeedback(props.message || '')
  }, [serverErrors, props.message])
  useEffect(() => {
    const first = formRef.current?.querySelector<HTMLInputElement>(
      '[aria-invalid="true"]',
    )
    if (first) first.focus()
    else if (props.message) feedbackRef.current?.focus()
  }, [serverErrors, props.message])
  const change = (event: React.ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget
    form.setData(input.name as keyof AuthData, input.value)
    if (errors[input.name] && input.form)
      setErrors((previous) => ({
        ...previous,
        [input.name]: fieldError(input, input.form!, registration),
      }))
    if (
      input.name === 'password' &&
      errors.password_confirmation &&
      input.form
    ) {
      const confirmation = input.form.elements.namedItem(
        'password_confirmation',
      ) as HTMLInputElement
      setErrors((previous) => ({
        ...previous,
        password_confirmation: fieldError(
          confirmation,
          input.form!,
          registration,
        ),
      }))
    }
  }
  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (form.processing) return
    const inputs = Array.from(
      event.currentTarget.querySelectorAll<HTMLInputElement>('input[required]'),
    )
    const next: Record<string, string> = {}
    for (const input of inputs)
      next[input.name] = fieldError(input, event.currentTarget, registration)
    setErrors(next)
    const invalid = inputs.find((input) => next[input.name])
    if (invalid) {
      setFeedback(t('access.please_check_the_highlighted_fields'))
      invalid.focus()
      return
    }
    setFeedback('')
    form.submit('post', registration ? routes.registration.store.url() : routes.login.store.url(), {
      onFinish: () => {
        form.reset('password', 'password_confirmation')
        setRevealed({})
      },
    })
  }
  const passwordField = (
    name: 'password' | 'password_confirmation',
    label: string,
  ) => {
    const confirmation = name === 'password_confirmation'
    const revealLabel = confirmation
      ? t(revealed[name] ? 'access.hide_password_confirmation' : 'access.show_password_confirmation')
      : t(revealed[name] ? 'access.hide_password' : 'access.show_password')
    return <PasswordField id={name} name={name} label={label} revealed={Boolean(revealed[name])}
      revealLabel={revealLabel} onReveal={()=>setRevealed(previous=>({...previous,[name]:!previous[name]}))}
      autoComplete={registration?'new-password':'current-password'} minLength={registration?8:undefined}
      required value={form.data[name]||''} onChange={change} error={errors[name]}
      help={registration&&!confirmation?t('access.use_at_least_8_characters'):undefined}
      helpId="password-hint"/>
  }
  return (
    <section className="ui-auth-content" aria-labelledby="auth-title">
      <Head title={registration ? t('access.create_account') : t('access.sign_in')} />
      <PageHeader variant="auth" titleId="auth-title"
        kicker={registration?t('access.new_account'):t('access.your_name_account',{name:product.name})}
        title={registration?t('access.create_your_account'):t('access.welcome_back')}
        description={registration?t('access.create_your_name_account',{name:product.name}):t('access.sign_in_to_pick_up_where')} />
      <form
        ref={formRef}
        className="ui-auth-form"
        method="post"
        action={registration ? routes.registration.store.url() : routes.login.store.url()}
        noValidate
        onSubmit={submit}
        aria-busy={form.processing}
      >
        <input type="hidden" name="_token" value={props.csrf_token} />
        {registration && (
          <Field
            className="ui-auth-field"
            id="name"
            name="name"
            label={t('access.full_name')}
            autoComplete="name"
            maxLength={100}
            required
            value={form.data.name || ''}
            onChange={change}
            error={errors.name}
          />
        )}
        <Field
          className="ui-auth-field"
          id="email"
          name="email"
          label={t('access.email_address')}
          type="email"
          autoComplete="email"
          inputMode="email"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={255}
          required
          value={form.data.email}
          onChange={change}
          error={errors.email}
        />
        {passwordField('password', t('access.password'))}
        {!registration && (
          <p className="ui-auth-forgot">
            <Link href={routes.password_recovery.create.url()}>{t('access.forgot_your_password')}</Link>
          </p>
        )}
        {registration &&
          passwordField('password_confirmation', t('access.confirm_password'))}
        <Button
          className="ui-auth-submit"
          emphasis="solid"
          type="submit"
          disabled={form.processing}
        >
          <span>
            {form.processing
              ? registration
                ? t('access.creating_account')
                : t('access.signing_in')
              : registration
                ? t('access.create_account')
                : t('access.sign_in')}
          </span>
          <span className="ui-auth-button-arrow" aria-hidden="true">
            →
          </span>
        </Button>
        <AuthFeedback tabIndex={-1} hidden={!feedback} ref={feedbackRef}>{feedback}</AuthFeedback>
        {props.notice && !feedback && <AuthFeedback tone={props.notice.tone} role="status">{props.notice.message}</AuthFeedback>}
        <p className="ui-auth-status" role="status" aria-live="polite">
          {form.processing ? t('access.please_wait') : ''}
        </p>
      </form>
      {!registration && <ExternalSignInLinks options={props.sign_in_options ?? []} />}
      {(registration || props.registrationEnabled) && <p className="ui-auth-switch">
        {registration ? t('access.already_have_an_account') : t('access.new_to_name', { name: product.name })}
        <Link href={registration ? routes.login.show.url() : routes.registration.create.url()}>
          {registration ? t('access.sign_in') : t('access.create_an_account')}{' '}
          <span aria-hidden="true">↗</span>
        </Link>
      </p>}
      {!registration && (
        <div className="ui-auth-note">
          <img
            src="/brand/icons/lock.svg"
            width={24}
            height={24}
            alt=""
          />
          <p>{t('access.on_a_shared_device_sign_out')}</p>
        </div>
      )}
    </section>
  )
}
