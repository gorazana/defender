import { Panel, RecordList, EmptyState } from "@core/components"
import routes from '../routes.generated'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Button, Callout, Skeleton, useConfirm } from '@core/components'
import { currentToken } from '@core/lib/csrf'
import { t } from '@core/lib/i18n'
type ExternalLink = { provider_id: string; provider_label: string; subject: string; created_at: string }
export function ExternalLinks({ url, own = false }: { url: string; own?: boolean }) {
  const confirm = useConfirm()
  const [rows, setRows] = useState<ExternalLink[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    try {
      const response = await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal })
      if (!response.ok) throw new Error('load')
      const body = await response.json() as { data: ExternalLink[] }
      if (!signal?.aborted) { setRows(body.data); setError('') }
    } catch { if (!signal?.aborted) setError(t('access.external_error')) }
    finally { if (!signal?.aborted) setLoading(false) }
  }, [url])
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort() }, [load])
  const unlink = async (row: ExternalLink) => {
    if (pending.current) return
    pending.current = true
    if (!(await confirm({ title: t('access.external_unlink'), message: t('access.external_confirm'), confirmLabel: t('access.external_unlink'), intent: 'warning' }))) { pending.current = false; return }
    setBusy(true)
    try {
      const response = await fetch(routes.api_external_identities.destroy.url(), { method: 'DELETE', credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-CSRF-TOKEN': currentToken() }, body: JSON.stringify({ provider_id: row.provider_id, subject: row.subject }) })
      if (!response.ok) { setError(t(response.status === 409 ? 'access.external_required' : 'access.external_error')); return }
      await load()
    } catch { setError(t('access.external_error')) }
    finally { pending.current = false; setBusy(false) }
  }
  // PERF-F10c: a skeleton on first load only; a reload keeps the rows, marks
  // the list busy and still announces that it is loading.
  return <Panel><h2>{t('access.external_links')}</h2>
    {error && <Callout tone="danger" role="alert" message={error} />}
    {loading && rows.length > 0 && <p className="ui-sr-only" role="status">{t('access.external_loading')}</p>}
    {loading && rows.length === 0 ? <Skeleton rows={2} label={t('access.external_loading')} /> : rows.length === 0 ? (!loading && <EmptyState compact title={t('access.external_empty')} />) : <RecordList aria-busy={loading} rows={rows} rowKey={row=>`${row.provider_id}:${row.subject}`} renderRow={row=><>
      <strong>{row.provider_label || row.provider_id}</strong><p>{row.subject}</p>
      {own && <Button emphasis="ghost" label={t('access.external_unlink')} ariaLabel={`${t('access.external_unlink')}: ${row.provider_label || row.provider_id}`} isBusy={busy} busy={t('access.external_removing')} onClick={() => { void unlink(row) }} />}
    </>} />}
    {error && <Button emphasis="ghost" label={t('access.external_retry')} onClick={() => { void load() }} />}
  </Panel>
}
