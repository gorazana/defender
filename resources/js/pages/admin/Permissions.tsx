import routes from '../../routes.generated'
import { t } from '@core/lib/i18n'
import { useState } from 'react'
import { usePagedRows } from '@core/lib/pagedRows'
import {
  DataHead,
  DataTable,
  BulkBar,
  EmptyState,
  Pagination,
  Glyph,
  RowMenu,
  type DataTableColumn,
} from '@core/components'
import {
  DataToolbar,
  OptionMenu,
  FilterChips,
} from '@core/components/DataToolbar'
import type { PermissionsPage, PermissionRowView } from '../../types/generated'

export default function Permissions(props: PermissionsPage) {
  return <Catalogue key={props.list_url} {...props} />
}

function Catalogue(props: PermissionsPage) {
  const { query, export_url, filter_menu, sort_menu, filter_chips } = props
  const [selected, setSelected] = useState<string[]>([])
  // Lazy rows load inside the table region (shared kit behaviour).
  const { rows, pagination, root: region, loading, loadMore, loadFailed } = usePagedRows(
    props.rows,
    props.pagination,
    props.list_url,
    'access/admin/Permissions',
  )
  const columns: DataTableColumn<PermissionRowView>[] = [
    {
      key: 'name',
      label: t('access.permission'),
      hideable: false,
      render: (row) => (
        <span className="ui-identity">
          <span className="ui-data-mark ui-data-mark-sm" data-tone="purple">
            <Glyph name="lock" />
          </span>
          <span className="ui-identity-text">
            <span className="ui-identity-name">{row.description || row.name}</span>
            <code className="ui-identity-meta ui-permission-code">{row.name}</code>
          </span>
        </span>
      ),
    },
    {
      key: 'module',
      label: t('access.module'),
      render: (row) => <span className="ui-chip">{row.module}</span>,
    },
    {
      key: 'roles',
      label: t('access.granted_by_roles'),
      render: (row) =>
        row.roles?.length ? (
          <div className="ui-chips">
            {row.roles.slice(0, 2).map((role) => (
              <span className="ui-chip" key={role}>
                {role}
              </span>
            ))}
            {row.roles.length > 2 && (
              <span className="ui-chip">+{row.roles.length - 2}</span>
            )}
          </div>
        ) : (
          <span className="ui-cell-muted">{t('access.no_roles')}</span>
        ),
    },
    {
      key: 'direct',
      label: t('access.direct_grants'),
      numeric: true,
      render: (row) => row.direct_users,
    },
  ]
  const selectedExport = `${export_url}${export_url.includes('?') ? '&' : '?'}ids=${selected.join(',')}`
  return (
    <div className="ui-ws-page">
      <DataHead
        glyph="permissions"
        tone="purple"
        title={t('access.permissions')}
        help={{
          title: t('access.about_permissions'),
          body: t('access.each_module_declares_its_permissions_in'),
        }}
        description={t('access.the_catalogue_each_module_declares_in')}
      />
      <section className="ui-data" aria-labelledby="permissions-heading">
        <h2 className="ui-sr-only" id="permissions-heading">
          {t('access.permission_catalogue')}
        </h2>
        <DataToolbar
          form="permissions-query"
          action={routes.permissions.index.url()}
          search={query.search}
          label={t('access.search_permissions')}
          placeholder={t('access.search_permissions_by_name_or_description')}
          hidden={{ per_page: query.per_page }}
          table="permissions"
          columns={columns.filter((column) => column.hideable !== false)}
          exportUrl={export_url}
          menus={
            <>
              <OptionMenu {...filter_menu} />
              <OptionMenu {...sort_menu} />
            </>
          }
        />
        <FilterChips chips={filter_chips} />
        {rows.length > 0 ? (
          <>
            <BulkBar
              id="permissions-bulk"
              table="permissions-table"
              noun="permissions"
              singular="permission"
              selectedCount={selected.length}
              totalCount={rows.length}
              onClear={() => setSelected([])}
              onToggleAll={(checked) =>
                setSelected(checked ? rows.map((row) => row.key) : [])
              }
              exportUrl={selectedExport}
              onExport={() => window.location.assign(selectedExport)}
            />
            <div ref={region} aria-busy={loading}>
              <DataTable
                name="permissions"
                id="permissions-table"
                labelledby="permissions-heading"
                columns={columns}
                rows={rows}
                rowKey={(row) => row.key}
                selectable
                selectedIds={selected}
                onSelectionChange={(ids) => setSelected(ids.map(String))}
                selectForm="permissions-bulk"
                selectName="ids[]"
                selectNoun="permission"
                selectAriaLabel={(row) => t('access.select_name', { name: row.name })}
                sort={{
                  key: query.sort,
                  desc: ['roles', 'direct'].includes(query.sort),
                  href: (key) =>
                    props.columns.find((column) => column.key === key)
                      ?.sort_url || props.list_url,
                }}
                rowMenu={(row) => (
                  <RowMenu
                    label={t('access.actions_for_name', { name: row.name })}
                    items={row.menu.map((item) => ({
                      label: item.label,
                      glyph: item.glyph,
                      href: item.href,
                    }))}
                  />
                )}
              />
            </div>
          </>
        ) : (
          <EmptyState
            icon="permissions"
            title={t('access.no_permissions_match_this_view')}
            body={t('access.try_another_search_module_or_usage')}
            action={{
              label: t('access.clear_search_and_filters'),
              href: routes.permissions.index.url(),
            }}
          />
        )}
        <Pagination {...pagination} loadMore={loadMore} loadingMore={loading} loadFailed={loadFailed} from={props.pagination.from} />
      </section>
      <p className="ui-help ui-data-note">
        {t('access.modules_declare_their_permissions_in_code')}
      </p>
    </div>
  )
}
