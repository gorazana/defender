import '../../styles/auth.css'
import React, { useEffect, useRef, useState } from 'react'
import { t } from '@core/lib/i18n'

/** Native navigation is required for the provider redirect, including when
 * reauthenticating during initial MFA setup. */
export function ExternalSignInLinks({ options }: { options: { label: string; url: string }[] }) {
  const [externalPending, setExternalPending] = useState('')
  const externalNavigation = useRef(false)
  useEffect(() => {
    const restore = () => { externalNavigation.current = false; setExternalPending('') }
    window.addEventListener('pageshow', restore)
    return () => window.removeEventListener('pageshow', restore)
  }, [])
  const startExternal = (event: React.MouseEvent<HTMLAnchorElement>, url: string) => {
    // Preserve modified clicks, auxiliary buttons and explicit new-tab targets.
    if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || (event.currentTarget.target && event.currentTarget.target !== '_self')) return
    if (externalNavigation.current) { event.preventDefault(); return }
    externalNavigation.current = true
    setExternalPending(url)
    // First activation remains ordinary browser navigation to the OIDC endpoint.
  }
  return <>
    {options.map((option) => <p key={option.url} className="ui-auth-switch"><a className="ui-button ui-auth-sso-link" data-emphasis="ghost" href={option.url} aria-busy={externalPending === option.url || undefined} aria-disabled={externalPending ? true : undefined} onClick={(event) => startExternal(event, option.url)}>{t('access.continue_with', { label: option.label })}</a></p>)}
    {!!options.length && <p className="ui-auth-status" role="status" aria-label={t('access.external_sign_in')} aria-live="polite">{externalPending ? t('access.signing_in') : ''}</p>}
  </>
}
