import { useEffect, useState, type ReactNode } from 'react'
import PublicLayout from '@core/layouts/PublicLayout'
import { Callout } from '@core/components'
import { usePublicBranding } from '@core/lib/app'
import { t } from '@core/lib/i18n'

// PA-23: signed-in pages encrypt their browser history, which browsers allow
// only in a secure context (HTTPS or localhost). On a plain-HTTP address of
// another host sign-in cannot complete, so every sign-in page says so first.
export function SecureContextNotice() {
  const [insecure, setInsecure] = useState(false)
  useEffect(() => {
    setInsecure(typeof window !== 'undefined' && window.isSecureContext === false)
  }, [])
  if (!insecure) return null
  return <Callout className="ui-auth-notice" tone="warning" role="alert" message={t('core.secure_context_required')} />
}

export function AuthLayout({ children, inlineFeedback = false }: { children: ReactNode; inlineFeedback?: boolean }) {
  const branding = usePublicBranding()
  return (
    <PublicLayout branding={branding} noIndex inlineFeedback={inlineFeedback}>
      <SecureContextNotice />
      {children}
    </PublicLayout>
  )
}
