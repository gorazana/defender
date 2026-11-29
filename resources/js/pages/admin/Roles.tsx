import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import React, { useEffect, useState } from 'react'
import { Link, router } from '@inertiajs/react'
import {
  DataHead,
  DataTable,
  BulkBar,
  EmptyState,
  Pagination,
  Glyph,
  Button,
  RowMenu,
  useConfirm,
  type DataTableColumn,
  type RowMenuItem,
} from '@core/components'
import {
  DataToolbar,
  OptionMenu,
  FilterChips,
} from '@core/components/DataToolbar'
import type { RolesPage, RoleRowView } from '../../types/generated'
import { usePagedRows } from '@core/lib/pagedRows'
import { RoleDrawer } from '../../components/RoleDrawer'

export default function Roles(props: RolesPage) {
  return <RoleDirectory key={props.list_url} {...props} />
}

function RoleDirectory(props: RolesPage) {
  const {
    rows: initialRows,
    can,
    query,
    export_url,
    create_url,
    list_url,
    filter_menu,
    sort_menu,
    filter_chips,
    pagination: initialPagination,
    drawer,
  } = props

  const { rows, pagination, root, loading, loadMore, loadFailed } = usePagedRows(
    initialRows,
    initialPagination,
    list_url,
    'access/admin/Roles',
  )
  const confirm = useConfirm()
  const [deleting, setDeleting] = useState(false)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  // The page stays mounted across same-page responses (PERF-F10a): drop
  // selected keys whose rows are gone (deleted, filtered or paged away).
  useEffect(() => {
    const present = new Set(rows.map((r) => r.key))
    setSelectedIds((ids) => (ids.every((id) => present.has(id)) ? ids : ids.filter((id) => present.has(id))))
  }, [rows])

  const columns: DataTableColumn<RoleRowView>[] = [
    {
      key: 'name',
      label: t('access.role'),
      sortable: true,
      render: (r) => (
        <Link className="ui-identity" href={r.view_url}>
          <span className="ui-data-mark ui-data-mark-sm" data-tone="secondary">
            <Glyph name="roles" />
          </span>
          <span className="ui-identity-text">
            <span className="ui-identity-name">{r.name}</span>
            <span className="ui-identity-meta">
              <code>{r.slug}</code>
            </span>
          </span>
        </Link>
      ),
    },
    {
      key: 'description',
      label: t('access.description'),
      render: (r) =>
        r.description ? (
          r.description
        ) : (
          <span className="ui-cell-muted">{t('access.no_description')}</span>
        ),
    },
    {
      key: 'modules',
      label: t('access.modules'),
      render: (r) => {
        if (!r.modules || r.modules.length === 0) {
          return <span className="ui-cell-muted">{t('access.no_access')}</span>
        }
        const shown = r.modules.slice(0, 2)
        const remaining = r.modules.length - 2
        return (
          <div className="ui-chips">
            {shown.map((m) => (
              <span key={m} className="ui-chip">
                {m}
              </span>
            ))}
            {remaining > 0 && <span className="ui-chip">+{remaining}</span>}
          </div>
        )
      },
    },
    {
      key: 'members',
      label: t('access.members'),
      numeric: true,
      sortable: true,
      render: (r) => r.users,
    },
    {
      key: 'permissions',
      label: t('access.permissions'),
      numeric: true,
      sortable: true,
      render: (r) => r.permissions,
    },
  ]

  const hasFilter = Boolean(
    query.search || (filter_chips && filter_chips.length > 0),
  )

  const handleBulkDelete = async (e: React.MouseEvent) => {
    e.preventDefault()
    if (selectedIds.length === 0 || deleting) return
    setDeleting(true)
    const accepted = await confirm({
      title: t('access.delete_roles'),
      message:
        t('access.delete_the_selected_roles_they_are'),
      confirmLabel: t('access.delete_roles'),
      intent: 'danger',
    })
    if (!accepted) {
      setDeleting(false)
      return
    }
    router.post(
      routes.roles.bulk.url(),
      {
        action: 'delete',
        'ids[]': selectedIds,
        return: list_url,
      },
      { onSuccess: () => setSelectedIds([]), onFinish: () => setDeleting(false) },
    )
  }

  const selectedExport = `${export_url}${export_url.includes('?') ? '&' : '?'}ids=${selectedIds.join(',')}`
  const sortURL = (key: string) => {
    const url = new URL(list_url, window.location.origin)
    url.searchParams.delete('page')
    url.searchParams.set('sort', key)
    return url.pathname + url.search
  }
  const handleExportSelected = () => {
    if (selectedIds.length === 0) return
    window.location.assign(selectedExport)
  }

  return (
    <div className="ui-ws-page">
      <DataHead
        glyph="roles"
        tone="secondary"
        title={t('access.roles')}
        help={{
          title: t('access.about_roles'),
          body: t('access.a_role_bundles_the_permissions_for'),
        }}
        description={t('access.roles_bundle_permissions_for_jobs_in')}
        actions={
          can.create ? (
            <Button
              label={t('access.new_role')}
              href={create_url}
              glyph="add"
              emphasis="solid"
            />
          ) : undefined
        }
      />

      <section className="ui-data" aria-labelledby="roles-heading">
        <h2 className="ui-sr-only" id="roles-heading">
          {t('access.role_directory')}
        </h2>

        <DataToolbar
          form="roles-query"
          action={routes.roles.index.url()}
          search={query.search}
          hidden={{
            per_page:
              initialPagination.sizes?.find((size) => size.selected)?.value ??
              25,
          }}
          placeholder={t('access.search_roles_by_name_or_description')}
          label={t('access.search_roles')}
          table="roles"
          columns={columns}
          exportUrl={export_url}
          menus={
            <>
              {filter_menu && <OptionMenu {...filter_menu} />}
              {sort_menu && <OptionMenu {...sort_menu} />}
            </>
          }
        />
        <FilterChips chips={filter_chips} />

        {rows.length > 0 ? (
          <>
            {can.bulk && (
              <BulkBar
                id="roles-bulk"
                table="roles-table"
                noun="roles"
                singular="role"
                action={routes.roles.bulk.url()}
                returnUrl={list_url}
                selectedCount={selectedIds.length}
                totalCount={rows.length}
                exportUrl={export_url ? selectedExport : undefined}
                onClear={() => setSelectedIds([])}
                onToggleAll={(checked) =>
                  setSelectedIds(checked ? rows.map((r) => r.key) : [])
                }
                onExport={handleExportSelected}
              >
                {can.delete && (
                  <>
                    <Button
                      variant="bulk"
                      type="submit"
                      name="action"
                      value="delete"
                      intent="danger"
                      onClick={handleBulkDelete}
                      disabled={deleting}
                    >
                      <Glyph name="delete" />
                      <span>{t('access.delete')}</span>
                    </Button>
                    <span className="ui-bulkbar-sep" aria-hidden="true" />
                  </>
                )}
              </BulkBar>
            )}

            <div ref={root} aria-busy={loading}>
              <DataTable<RoleRowView>
                name="roles"
                id="roles-table"
                columns={columns.map((column) => ({
                  ...column,
                  sortable: Boolean(column.sortable),
                }))}
                sort={{
                  key: query.sort,
                  desc: query.sort !== 'name',
                  href: sortURL,
                }}
                rows={rows}
                rowKey={(r) => r.key}
                selectable={can.bulk}
                selectedIds={selectedIds}
                onSelectionChange={(ids) => setSelectedIds(ids.map(String))}
                selectForm="roles-bulk"
                selectName="ids[]"
                selectAriaLabel={(r) => t('access.select_name', { name: r.name })}
                rowMenu={(r) => (
                  <RowMenu
                    label={t('access.actions_for_name', { name: r.name })}
                    items={r.menu as unknown as RowMenuItem[]}
                  />
                )}
              />
            </div>
          </>
        ) : (
          <EmptyState
            icon="roles"
            title={hasFilter ? t('access.no_roles_match_this_view') : t('access.no_roles_yet')}
            body={
              hasFilter
                ? t('access.try_another_name_usage_or_module')
                : t('access.create_a_role_to_group_permissions')
            }
            action={
              hasFilter
                ? { label: t('access.clear_search_and_filters'), href: routes.roles.index.url() }
                : can.create
                  ? {
                      label: t('access.new_role'),
                      href: create_url,
                      emphasis: 'solid',
                      glyph: 'add',
                    }
                  : undefined
            }
          />
        )}

        <Pagination {...pagination} loadMore={loadMore} loadingMore={loading} loadFailed={loadFailed} />
      </section>

      {drawer && <RoleDrawer key={`${drawer.kind}:${drawer.action ?? drawer.role?.id ?? 'new'}`} drawer={drawer} />}
    </div>
  )
}
