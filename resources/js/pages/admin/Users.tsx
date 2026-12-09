import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React, { useEffect, useMemo, useState } from 'react'
import { Link, router, usePage } from '@inertiajs/react'
import {
  DataHead,
  DataToolbar,
  OptionMenu,
  FilterChips,
  DataTable,
  DataTableColumn,
  BulkBar,
  BulkActionMenu,
  RowMenu,
  RowMenuItem,
  Pagination,
  EmptyState,
  Glyph,
  Avatar,
  Status,
  Button,
  OneTimeSecret,
  useConfirm,
} from '@core/components'
import type { UsersPage, UserRowView, PendingInvitationView } from '../../types/generated'
import { RegisterFilters, RegisterChips, registerSort, registerHidden } from '@core/components/DataToolbar/RegisterFilters'
import { exportViewURL } from '@core/components/DataToolbar/DataToolbar'
import { registerColumns } from '@core/lib/registerColumns'
import { usePagedRows } from '@core/lib/pagedRows'
import { UserDrawer } from '../../components/UserDrawer'

export default function Users(props: UsersPage) {
  return <UserDirectory key={props.listUrl} {...props} />
}

function UserDirectory({
  rows: initialRows,
  person_columns,
  register,
  columns,
  query,
  pagination: initialPagination,
  can,
  createUrl,
  listUrl,
  exportUrl,
  filterMenu,
  filterChips,
  sortMenu,
  bulkRoles,
  drawer,
  closeUrl,
  linkReveal,
  invitations,
  inviteHelpUrl,
}: UsersPage) {
  // UX-W2: the platform's operators do not sign in to a tenant.
  const platform = usePage<{ shell?: { realm?: string } }>().props.shell?.realm === 'platform'
  const { rows, pagination, root, loading, loadMore, loadFailed } = usePagedRows(
    initialRows,
    initialPagination,
    listUrl,
    'access/admin/Users',
  )
  const confirm = useConfirm()
  const [selectedIds, setSelectedIds] = useState<string[]>([])

  const selectableRows = useMemo(() => rows.filter((r) => !r.isSelf), [rows])
  // The page stays mounted across same-page responses (PERF-F10a): drop
  // selected keys whose rows are gone (filtered or paged away).
  useEffect(() => {
    const present = new Set(selectableRows.map((r) => r.key))
    setSelectedIds((ids) => (ids.every((id) => present.has(id)) ? ids : ids.filter((id) => present.has(id))))
  }, [selectableRows])

  const isFiltered =
    Boolean(query.search) ||
    Boolean(query.status) ||
    Boolean(query.roleId && query.roleId > 0) || Boolean(Object.keys(register?.params ?? {}).length)

  const tableColumns: DataTableColumn<UserRowView>[] = useMemo(
    () => [
      {
        key: 'name',
        label: t('access.name'),
        sortable: true,
        render: (row) => (
          <Link className="ui-identity" href={row.viewUrl}>
            <Avatar name={row.name} size="sm" shape="tile" />
            <span className="ui-identity-text">
              <span className="ui-identity-name">{row.name}</span>
              {row.isSelf && <span className="ui-identity-meta">{t('access.you')}</span>}
            </span>
          </Link>
        ),
      },
      ...registerColumns<UserRowView>(person_columns),
      {
        key: 'email',
        label: t('access.email'),
        sortable: true,
      },
      {
        key: 'status',
        label: t('access.status'),
        render: (row) => <Status status={row.status} />,
      },
      {
        key: 'roles',
        label: t('access.roles'),
        render: (row) => {
          const roles = row.roles ?? []
          return (
          <div className="ui-chips">
            {roles.length > 0 ? (
              roles.slice(0, 2).map((role) => (
                <span key={role} className="ui-chip">
                  {role}
                </span>
              ))
            ) : (
              <span className="ui-cell-muted">{t('access.no_roles')}</span>
            )}
            {roles.length > 2 && (
              <span className="ui-chip ui-chip-meta">
                +{roles.length - 2}
              </span>
            )}
          </div>
          )
        },
      },
      {
        key: 'last-active',
        label: t('access.last_active'),
        sortable: true,
        render: (row) =>
          row.lastActive ? (
            <time
              dateTime={row.lastActiveAt || undefined}
              title={row.lastActiveAt || undefined}
            >
              {row.lastActive}
            </time>
          ) : (
            <span className="ui-cell-muted">{t('access.never_signed_in')}</span>
          ),
      },
      {
        key: 'created',
        label: t('access.created'),
        sortable: true,
        defaultHidden: true,
        render: (row) => (
          <time dateTime={row.createdAtIso}>{row.createdAt}</time>
        ),
      },
    ],
    [person_columns],
  )

  const handleBulkAction = async (e: React.MouseEvent, actionValue: string) => {
    e.preventDefault()
    if (selectedIds.length === 0) return

    if (actionValue === 'deactivate') {
      const ok = await confirm({
        title: t('access.deactivate'),
        message:
          t('access.deactivate_the_selected_accounts_they_are'),
        confirmLabel: t('access.deactivate'),
        intent: 'danger',
      })
      if (!ok) return
    }

    router.post(routes.users.bulk.url(), {
      action: actionValue,
      'ids[]': selectedIds,
      return: listUrl,
    }, { onSuccess: () => setSelectedIds([]) })
  }

  const selectedExport = `${exportUrl}${exportUrl.includes('?') ? '&' : '?'}ids=${selectedIds.join(',')}`
  const sortURL = (key: string) => {
    const url = new URL(listUrl, window.location.origin)
    url.searchParams.delete('page')
    url.searchParams.set(
      'sort',
      columns.find((column) => column.key === key)?.sort || key,
    )
    return url.pathname + url.search
  }
  const activeSort = columns.find((column) => column.active)
  const handleExportSelected = () => {
    if (selectedIds.length === 0) return
    window.location.assign(exportViewURL(selectedExport, 'users'))
  }

  const toolbarColumns = useMemo(
    () => [
      ...registerColumns<UserRowView>(person_columns).map(({key,label}) => ({key,label})),
      { key: 'email', label: t('access.email') },
      { key: 'status', label: t('access.status') },
      { key: 'roles', label: t('access.roles') },
      { key: 'last-active', label: t('access.last_active') },
      { key: 'created', label: t('access.created') },
    ],
    [person_columns],
  )

  return (
    <div className="ui-ws-page">
      <DataHead
        glyph="people"
        tone="primary"
        title={t('access.users')}
        description={t(platform ? 'access.users_description_platform' : 'access.everyone_who_can_sign_in_to')}
        help={{
          title: t('access.about_users'),
          body: t(platform ? 'access.users_help_platform' : 'access.everyone_who_can_sign_in_to_2'),
        }}
        actions={
          can.create ? (
            <Button
              label={t('access.new_user')}
              href={createUrl}
              emphasis="solid"
              glyph="add"
            />
          ) : null
        }
      />

      {linkReveal && (
        <OneTimeSecret
          value={linkReveal.url}
          name={linkReveal.name}
          email={linkReveal.email}
          title={t(linkReveal.purpose === 'reset' ? 'access.reset_link_shown_once' : 'access.invitation_link_shown_once')}
          help={t(linkReveal.mailed ? 'access.link_help_mailed' : 'access.link_help_not_mailed', { date: new Date(linkReveal.expiresAt).toLocaleString() })}
        />
      )}

      {invitations && invitations.length > 0 && (
        <section className="ui-data" aria-labelledby="invitations-heading">
          <h2 className="ui-sr-only" id="invitations-heading">
            {t('access.pending_invitations')}
          </h2>
          <DataTable<PendingInvitationView>
            name="pending-invitations"
            plain
            labelledby="invitations-heading"
            caption={t('access.pending_invitations')}
            rows={invitations}
            rowKey="key"
            columns={[
              {
                key: 'name',
                label: t('access.name'),
                render: (invitation) => (
                  <Link className="ui-identity" href={invitation.viewUrl}>
                    <Avatar name={invitation.name} size="sm" shape="tile" />
                    <span className="ui-identity-text">
                      <span className="ui-identity-name">{invitation.name}</span>
                    </span>
                  </Link>
                ),
              },
              { key: 'email', label: t('access.email') },
              {
                key: 'expiresAt',
                label: t('access.status'),
                render: (invitation) => `${t('access.invitation_expires', { date: new Date(invitation.expiresAt).toLocaleString() })} · ${t(invitation.mailed ? 'access.link_emailed' : 'access.link_not_emailed')}`,
              },
              {
                key: 'actions',
                label: t('access.actions'),
                render: (invitation) => (
                  <>
                    {invitation.newLinkAction && (
                      <Button
                        size="small"
                        label={t('access.new_link')}
                        onClick={() => router.post(invitation.newLinkAction!, { return: listUrl })}
                      />
                    )}
                    {invitation.withdrawAction && (
                      <Button
                        size="small"
                        intent="danger"
                        label={t('access.withdraw_invitation')}
                        onClick={async () => {
                          if (await confirm({ title: t('access.withdraw_invitation'), message: t('access.confirm_withdraw_invitation', { name: invitation.name }), confirmLabel: t('access.withdraw_invitation'), intent: 'danger' })) {
                            router.post(invitation.withdrawAction!, { return: listUrl })
                          }
                        }}
                      />
                    )}
                  </>
                ),
              },
            ]}
          />
        </section>
      )}

      <section className="ui-data" aria-labelledby="users-heading">
        <h2 className="ui-sr-only" id="users-heading">
          {t('access.user_directory')}
        </h2>

        <DataToolbar
          form="users-query"
          action={routes.users.index.url()}
          search={query.search}
          label={t('access.search_users_by_name_or_email')}
          placeholder={t('access.search_users_by_name_or_email_2')}
          table="users"
          columns={toolbarColumns}
          exportUrl={exportUrl}
          exportVisibleColumns
          hidden={registerHidden(register,query.perPage)}
          menus={
            <>
              <RegisterFilters view={register} form="users-query" />
              {filterMenu && <OptionMenu {...filterMenu} />}
              {sortMenu && !register?.sort && <OptionMenu {...sortMenu} />}
            </>
          }
        />

        <FilterChips chips={filterChips} />
        <RegisterChips view={register} pager={pagination} />

        {can.bulk && rows.length > 0 && (
          <BulkBar
            id="users-bulk"
            table="users-table"
            noun="users"
            singular="user"
            action={routes.users.bulk.url()}
            returnUrl={listUrl}
            selectedCount={selectedIds.length}
            totalCount={selectableRows.length}
            exportUrl={exportUrl ? selectedExport : undefined}
            onClear={() => setSelectedIds([])}
            onToggleAll={(checked) =>
              setSelectedIds(checked ? selectableRows.map((r) => r.key) : [])
            }
            onExport={handleExportSelected}
          >
            {bulkRoles && bulkRoles.length > 0 && (
              <>
                <BulkActionMenu glyph="roles" label={t('access.add_to_role')} heading={t('access.add_the_selected_users_to')}>
                    {bulkRoles.map((role) => (
                      <Button
                        key={role.value}
                        variant="menu"
                        type="submit"
                        name="action"
                        value={role.value}
                        onClick={(e) => handleBulkAction(e, role.value)}
                      >
                        <Glyph name="roles" />
                        <span>{role.label}</span>
                      </Button>
                    ))}
                </BulkActionMenu>
                <span className="ui-bulkbar-sep" aria-hidden="true" />
              </>
            )}

            <Button
              variant="bulk"
              type="submit"
              name="action"
              value="activate"
              onClick={(e) => handleBulkAction(e, 'activate')}
            >
              <Glyph name="check-circle" />
              <span>{t('access.activate')}</span>
            </Button>

            <Button
              variant="bulk"
              type="submit"
              name="action"
              value="deactivate"
              intent="danger"
              onClick={(e) => handleBulkAction(e, 'deactivate')}
            >
              <Glyph name="ban" />
              <span>{t('access.deactivate')}</span>
            </Button>

            <span className="ui-bulkbar-sep" aria-hidden="true" />
          </BulkBar>
        )}

        <div ref={root} aria-busy={loading}>
          <DataTable<UserRowView>
            name="users"
            id="users-table"
            labelledby="users-heading"
            columns={tableColumns.map((column) => ({
              ...column,
              sortable: register ? register.columns.some(meta => meta.key === column.key) : Boolean(columns.find(meta => meta.key === column.key)?.sortable),
            }))}
            sort={register?.sort ? registerSort(register,pagination) : {key:activeSort?.key || '',desc:Boolean(activeSort?.desc),href:key => registerSort(register,pagination)?.href?.(key) || sortURL(key)}}
            rows={rows}
            rowKey={(r) => r.key}
            selectable={can.bulk}
            selectedIds={selectedIds}
            onSelectionChange={(ids) => setSelectedIds(ids.map(String))}
            isRowSelectable={(r) => !r.isSelf}
            selectForm="users-bulk"
            selectName="ids[]"
            selectAriaLabel={(r) => t('access.select_name', { name: r.name })}
            rowMenu={(r) => (
              <RowMenu
                label={t('access.actions_for_name', { name: r.name })}
                items={r.menu as unknown as RowMenuItem[]}
              />
            )}
            emptyState={
              <EmptyState
                help={inviteHelpUrl ? { href: inviteHelpUrl, label: t('core.help_learn_how') } : undefined}
                icon="members"
                title={
                  isFiltered ? t('access.no_users_match_this_view') : t('access.no_users_yet')
                }
                body={
                  isFiltered
                    ? t('access.try_another_name_email_status_or')
                    : t('access.add_the_first_account_for_this')
                }
                action={
                  isFiltered
                    ? {
                        label: t('access.clear_search_and_filters'),
                        href: routes.users.index.url(),
                      }
                    : can.create
                      ? {
                          label: t('access.new_user'),
                          href: createUrl,
                          emphasis: 'solid',
                          glyph: 'add',
                        }
                      : undefined
                }
              />
            }
          />
        </div>
        <Pagination {...pagination} loadMore={loadMore} loadingMore={loading} loadFailed={loadFailed} />
      </section>

      {drawer && <UserDrawer key={`${drawer.kind}:${drawer.view?.id ?? drawer.form?.action ?? ''}`} drawer={drawer} closeUrl={closeUrl || listUrl} />}
    </div>
  )
}
