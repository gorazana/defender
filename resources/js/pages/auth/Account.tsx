import { Panel, RecordList, EmptyState } from "@core/components"
import routes from '../../routes.generated'
import '../../../styles/account.css'
import { t } from '@core/lib/i18n'
import React, { useEffect, useState } from 'react'
import { ExternalLinks } from '../../components/ExternalLinks'
import { AccountAvatar } from '../../components/AccountAvatar'
import { usePage } from '@inertiajs/react'
import {
  Avatar,
  Button,
  Callout,
  DescriptionList,
  DataHead,
  DataTable,
  Field,
} from '@core/components'
import { WorkspaceLayout } from '@core/layouts/WorkspaceLayout'
import { usePageForm } from '@core/lib/form'
import { formatDate, formatTimeAgo } from '@core/lib/format'
import type { SharedProps } from '@core/types/page'
import type { AccountPage, AccountSessionView } from '../../types/generated'

type AccountTab = 'profile' | 'security' | 'sessions' | 'access'
const tabs: AccountTab[] = ['profile', 'security', 'sessions', 'access']
/** "#password" belongs to the security tab; unknown hashes open the profile. */
function tabFromHash(): AccountTab {
  const hash = typeof window === 'undefined' ? '' : window.location.hash.replace('#', '')
  if (hash === 'password') return 'security'
  return (tabs as string[]).includes(hash) ? (hash as AccountTab) : 'profile'
}
/** Sessions shown before "Show all" (UX-W2: the list was unbounded). */
const RECENT_SESSIONS = 5

export default function Account(props: AccountPage) {
  // UX-W2: four tabs instead of one 12,000 px page; the hash keeps the tab
  // across reloads and lets other pages link to #security or #sessions.
  const [tab, setTab] = useState<AccountTab>(tabFromHash)
  const [allSessions, setAllSessions] = useState(false)
  useEffect(() => {
    const sync = () => setTab(tabFromHash())
    window.addEventListener('hashchange', sync)
    return () => window.removeEventListener('hashchange', sync)
  }, [])
  const { csrf_token } = usePage<SharedProps>().props
  const password = usePageForm({
    current_password: '',
    password: '',
    password_confirmation: '',
  })
  const logout = usePageForm({})
  const verification = usePageForm({})
  const sessions = usePageForm({})
  const device = (row: AccountSessionView) => row.device || t('access.unknown_browser')
  const ended = (row: AccountSessionView) =>
    row.ended
      ? t(`access.session_ended_${row.ended}`)
      : row.current
        ? t('access.this_device')
        : t('access.signed_in')
  const security = props.security
  return (
    <div className="ui-ws-page">
      <DataHead glyph="profile" tone="primary" kicker={t('access.your_profile')} title={t('access.my_account')}
        description={t('access.your_details_the_access_your_roles')} />
      <nav className="ui-tabs" aria-label={t('access.account_sections')}>
        {tabs.map((key) => (
          <a key={key} className="ui-tab" href={`#${key}`} aria-current={tab === key ? 'page' : undefined}
            onClick={() => setTab(key)}>{t(`access.account_tab_${key}`)}</a>
        ))}
      </nav>
      {tab === 'profile' && <>
      <div className="ui-ws-columns ui-ws-columns-wide">
        <Panel
          data-ui-guide="access.profile.details" className="ui-profile"
          aria-labelledby="profile-title"
        >
          <div className="ui-profile-identity">
            <Avatar name={props.name} src={props.avatar_url} size="xl" />
            <div>
              <h2 id="profile-title">{props.name}</h2>
              <p className="ui-muted">{props.email}</p>
              <span className="ui-signed-in">
                <span aria-hidden="true">✓</span>{' '}{t('access.signed_in')}
              </span>
            </div>
          </div>
          <DescriptionList
            items={[
              { term: t('access.full_name'), value: props.name },
              { term: t('access.email_address'), value: props.email },
              { term: t('access.member_since'), value: props.member_since },
            ]}
          />
          <div className="ui-profile-actions">
            {props.can_view_dashboard && props.dashboard_url && (
              <Button
                label={t('access.open_workspace')}
                href={props.dashboard_url}
                emphasis="solid"
                glyph="home"
              />
            )}
            <form
              method="post"
              action={routes.logout.store.url()}
              onSubmit={(event) => {
                event.preventDefault()
                logout.submit('post', routes.logout.store.url())
              }}
            >
              <input type="hidden" name="_token" value={csrf_token} />
              <Button
                label={t('access.sign_out')}
                type="submit"
                emphasis="ghost"
                glyph="sign-out"
                busy={t('access.signing_out')}
                isBusy={logout.processing}
              />
            </form>
          </div>
          {props.avatar_upload_url && <AccountAvatar key={props.avatar_url || 'empty'} uploadURL={props.avatar_upload_url} removeURL={props.avatar_remove_url} />}
        </Panel>
        <Panel aria-labelledby="roles-title">
          <header className="ui-panel-header">
            <div>
              <h2 id="roles-title">{t('access.your_roles')}</h2>
              <p>{t('access.roles_group_the_permissions_you_need')}</p>
            </div>
            <span className="ui-badge">
              {t('access.roles_count', { count: props.roles.length })}
            </span>
          </header>
          {props.roles.length ? (
            <RecordList className="ui-role-list" rows={props.roles} rowKey={role=>role.name} renderRow={role=><>
                  <strong>{role.name}</strong>
                  <span>{role.description}</span>
            </>} />
          ) : (
            <EmptyState compact title={t('access.no_roles_are_assigned_to_your')} />
          )}
        </Panel>
      </div>
      {security.external_links_url && <ExternalLinks url={security.external_links_url} own />}
      </>}
      {tab === 'access' && (
      <Panel aria-labelledby="permissions-title">
        <header className="ui-panel-header">
          <div>
            <h2 id="permissions-title">{t('access.what_you_can_access')}</h2>
            <p>
              {t('access.these_permissions_come_from_your_roles')}
            </p>
          </div>
          <span className="ui-badge">{t('access.permissions_granted', { count: props.permission_count })}</span>
        </header>
        {props.permissions.length ? (
          // UX-W1-05: one collapsed group per module with a count; what each
          // permission allows first, its code only as a caption.
          <div className="ui-permission-groups">
            {props.permissions.map((group) => (
              <details key={group.module} className="ui-permission-group">
                <summary>
                  <span className="ui-permission-group-name">{group.module}</span>
                  <span className="ui-badge">{group.permissions.length}</span>
                </summary>
                <RecordList aria-label={t('access.module_permissions', { module: group.module })} rows={group.permissions} rowKey={row=>row.name} renderRow={row=><>
                      <span>{row.description || row.name}</span>
                      <code className="ui-permission-code">{row.name}</code>
                </>} />
              </details>
            ))}
          </div>
        ) : (
          <EmptyState compact title={t('access.no_permissions_are_assigned_to_your')} />
        )}
      </Panel>
      )}
      {tab === 'security' && (
      <Panel aria-labelledby="security-title">
        <header className="ui-panel-header">
          <div>
            <h2 id="security-title">{t('access.security')}</h2>
            <p>{t('access.how_your_account_is_protected')}</p>
          </div>
        </header>
        {security.two_factor_required && (
          <Callout tone="warning" message={t('access.two_step_verification_is_required_before')} />
        )}
        <DescriptionList variant="stacked" items={[
          {term:t('access.email_address'),value:<><span>{security.email_verified ? t('access.verified') : t('access.not_verified')}</span>
              {security.verification_url && (
                <form
                  method="post"
                  action={security.verification_url}
                  onSubmit={(event) => {
                    event.preventDefault()
                    verification.submit('post', security.verification_url!)
                  }}
                >
                  <input type="hidden" name="_token" value={csrf_token} />
                  <Button
                    label={t('access.send_verification_email')}
                    type="submit"
                    emphasis="secondary"
                    glyph="email"
                    busy={t('access.please_wait')}
                    isBusy={verification.processing}
                  />
                </form>
              )}</>},
          {term:t('access.password'),value:<><span>{security.password_changed_at ? t('access.changed_on', { date: formatDate(security.password_changed_at) }) : t('access.never_changed')}</span>
              <Button href="#password" emphasis="secondary" glyph="lock" label={t('access.change_password')} /></>},
          {term:t('access.two_step_verification'),value:<><span>{security.two_factor ? t('access.on') : t('access.off')}</span>
              <Button label={security.two_factor ? t('access.manage_two_step_verification') : t('access.set_up_two_step_verification')}
                href={security.two_factor_url} emphasis={security.two_factor_required ? 'solid' : 'secondary'} glyph="lock" /></>},
          {term:t('access.last_sign_in'),value:<><span>{security.last_sign_in_at ? formatDate(security.last_sign_in_at) : t('access.never_signed_in')}</span>
              <Button href="#sessions" emphasis="secondary" glyph="audit" label={t('access.account_tab_sessions')} onClick={() => setTab('sessions')} /></>}
        ]}/>
        {(security.personal_tokens_url || security.api_reference_url) && (
          <div className="ui-form-actions">
            {security.personal_tokens_url && (
              <Button
                label={t('access.manage_personal_api_tokens')}
                href={security.personal_tokens_url}
                emphasis="ghost"
                glyph="lock"
              />
            )}
            {security.api_reference_url && (
              <Button
                label={t('access.api_reference')}
                href={security.api_reference_url}
                emphasis="ghost"
                glyph="documents"
              />
            )}
          </div>
        )}

      </Panel>
      )}
      {tab === 'sessions' && (
      <Panel id="sessions" tabIndex={-1} aria-labelledby="sessions-title">
        <header className="ui-panel-header">
          <div>
            <h2 id="sessions-title">{t('access.where_you_are_signed_in')}</h2>
            <p>{t('access.sign_out_browsers_you_do_not_recognise')}</p>
          </div>
          {security.revoke_others_url && (
            <Button
              label={t('access.sign_out_everywhere_else')}
              emphasis="secondary"
              glyph="sign-out"
              busy={t('access.please_wait')}
              isBusy={sessions.processing}
              onClick={() => sessions.submit('post', security.revoke_others_url!)}
            />
          )}
        </header>
        <RecordList className="ui-role-list" rows={allSessions?security.sessions:security.sessions.slice(0,RECENT_SESSIONS)} rowKey={row=>row.id}
          rowProps={()=>({className:'ui-account-session'})} renderRow={row=><>
              <strong>
                {device(row)}
                {row.current && <span className="ui-badge">{t('access.this_device')}</span>}
              </strong>
              <span>
                {t('access.last_active_when_from', {
                  when: formatTimeAgo(row.last_seen_at),
                  address: row.address || t('access.unknown_address'),
                })}
              </span>
              {row.revoke_url && (
                <Button
                  label={t('access.sign_out')}
                  ariaLabel={t('access.sign_out_name', { name: device(row) })}
                  emphasis="ghost"
                  size="small"
                  glyph="sign-out"
                  onClick={() => sessions.submit('post', row.revoke_url!)}
                />
              )}
        </>} />
        {security.sessions.length > RECENT_SESSIONS && (
          <Button emphasis="ghost" glyph={allSessions ? 'chevron-up' : 'chevron-down'}
            label={allSessions ? t('access.show_recent_sessions') : t('access.show_all_sessions', { count: security.sessions.length })}
            onClick={() => setAllSessions(!allSessions)} />
        )}
        <h3 className="ui-subheading">{t('access.recent_sign_ins')}</h3>
        <DataTable<AccountSessionView>
          name=""
          plain
          label={t('access.recent_sign_ins')}
          rows={security.history}
          rowKey={(row) => row.id}
          columns={[
            { key: 'started_at', label: t('access.signed_in_on'), sortable: false, render: (row) => formatDate(row.started_at) },
            { key: 'device', label: t('access.browser'), sortable: false, render: device },
            { key: 'address', label: t('access.address'), sortable: false, render: (row) => row.address },
            { key: 'ended', label: t('access.status'), sortable: false, render: ended },
          ]}
        />
      </Panel>
      )}
      {tab === 'security' && (
      <Panel
        id="password"
        aria-labelledby="password-title"
        tabIndex={-1}
      >
        <header className="ui-panel-header">
          <div>
            <h2 id="password-title">{t('access.change_your_password')}</h2>
            <p>{t('access.use_at_least_8_characters_that')}</p>
          </div>
        </header>
        <form
          className="ui-form"
          method="post"
          action={routes.account_password.update.url()}
          noValidate
          onSubmit={(event) => {
            event.preventDefault()
            password.submit('post', routes.account_password.update.url(), {
              onFinish: () => password.reset(),
            })
          }}
        >
          <input type="hidden" name="_token" value={csrf_token} />
          <div className="ui-form-grid">
            <Field
              id="current_password"
              name="current_password"
              type="password"
              label={t('access.current_password')}
              autoComplete="current-password"
              required
              value={password.data.current_password}
              onChange={(event) =>
                password.setData('current_password', event.target.value)
              }
              error={password.errors.current_password}
            />
            <Field
              id="account-new-password"
              name="password"
              type="password"
              label={t('access.new_password')}
              autoComplete="new-password"
              minLength={8}
              maxLength={72}
              required
              value={password.data.password}
              onChange={(event) =>
                password.setData('password', event.target.value)
              }
              error={password.errors.password}
            />
            <Field
              id="password_confirmation"
              name="password_confirmation"
              type="password"
              label={t('access.confirm_new_password')}
              autoComplete="new-password"
              required
              value={password.data.password_confirmation}
              onChange={(event) =>
                password.setData('password_confirmation', event.target.value)
              }
              error={password.errors.password_confirmation}
            />
          </div>
          <div className="ui-form-actions">
            <Button
              label={t('access.change_password')}
              type="submit"
              emphasis="solid"
              busy={t('access.saving')}
              isBusy={password.processing}
            />
          </div>
        </form>
      </Panel>
      )}
    </div>
  )
}
Account.layout = (page: React.ReactNode) => (
  <WorkspaceLayout>{page}</WorkspaceLayout>
)
