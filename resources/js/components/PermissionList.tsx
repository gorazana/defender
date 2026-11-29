import { Button, ChoiceInput, RecordList, EmptyState } from "@core/components"
import { t } from '@core/lib/i18n'
import React, { useState } from 'react'
import { Glyph, SearchField } from '@core/components'
import type { PermissionGroupView } from '../types/generated'

export interface PermissionListProps {
  groups: PermissionGroupView[]
  /** Exact decimal permission IDs (`PermissionItemView.value`); never JS numbers. */
  selectedPermissionIds?: string[]
  onChange?: (ids: string[]) => void
  inheritedMap?: Map<string, string[]>
  readOnly?: boolean
}

export function PermissionList({
  groups,
  selectedPermissionIds = [],
  onChange,
  inheritedMap = new Map(),
  readOnly = false,
}: PermissionListProps) {
  const [search, setSearch] = useState('')
  const [openState, setOpenState] = useState<Record<string, boolean>>({})

  const selectedSet = new Set(selectedPermissionIds)

  const handleToggle = (id: string, checked: boolean) => {
    if (!onChange) return
    if (checked) {
      onChange([...selectedPermissionIds, id])
    } else {
      onChange(selectedPermissionIds.filter((item) => item !== id))
    }
  }

  const expandAll = () => {
    const next: Record<string, boolean> = {}
    groups.forEach((g) => {
      next[g.key] = true
    })
    setOpenState(next)
  }

  const collapseAll = () => {
    const next: Record<string, boolean> = {}
    groups.forEach((g) => {
      next[g.key] = false
    })
    setOpenState(next)
  }

  const toggleGroupOpen = (key: string) => {
    setOpenState((prev) => ({
      ...prev,
      [key]: !prev[key],
    }))
  }

  if (readOnly) {
    if (!groups || groups.length === 0) {
      return <EmptyState compact title={t('access.this_account_has_no_access_yet')} />
    }

    return (
      <div className="ui-access" data-access-groups>
        <div className="ui-access-tools">
          <Button variant="text" type="button" onClick={expandAll}>
            {t('access.expand_all')}
          </Button>
          <Button variant="text" type="button" onClick={collapseAll}>
            {t('access.collapse_all')}
          </Button>
        </div>
        {groups.map((group) => {
          const isOpen = openState[group.key] ?? false
          return (
            <details
              key={group.key}
              className="ui-access-group"
              data-access-group
              open={isOpen}
            >
              <summary
                className="ui-access-summary"
                onClick={(e) => {
                  e.preventDefault()
                  toggleGroupOpen(group.key)
                }}
              >
                <Glyph name="chevron-right" />
                <span className="ui-access-module">{group.module}</span>
                <span className="ui-access-count">
                  {t('access.permissions_count', { count: group.permissions.length })}
                </span>
              </summary>
              <div className="ui-access-body">
                <RecordList className="ui-permission-list" rows={group.permissions} rowKey={p=>p.value} renderRow={p=><>
                      <span>{p.description || p.name}</span>
                      <code className="ui-permission-code">{p.name}</code>
                </>} />
              </div>
            </details>
          )
        })}
      </div>
    )
  }

  const query = search.trim().toLowerCase()

  let totalVisible = 0

  return (
    <div className="ui-access" data-access-groups>
      <div className="ui-access-tools">
        <SearchField
          className="ui-access-find"
          id="permission-find"
          label={t('access.find_a_permission')}
          placeholder={t('access.find_a_permission_2')}
          value={search}
          clearable={false}
          onValueChange={setSearch}
        />
        <Button variant="text" type="button" onClick={expandAll}>
          {t('access.expand_all')}
        </Button>
        <Button variant="text" type="button" onClick={collapseAll}>
          {t('access.collapse_all')}
        </Button>
      </div>

      {groups.map((group) => {
        const filteredPermissions = group.permissions.filter((p) => {
          if (!query) return true
          const haystack = `${p.name} ${p.description}`.toLowerCase()
          return haystack.includes(query)
        })

        totalVisible += filteredPermissions.length
        if (filteredPermissions.length === 0 && query) {
          return null
        }

        const groupSelectedCount = group.permissions.filter((p) =>
          selectedSet.has(p.value),
        ).length

        const availablePermissions = group.permissions.filter((p) => !p.disabled)
        const allGroupChecked =
          availablePermissions.length > 0 &&
          availablePermissions.every((p) => selectedSet.has(p.value))

        const isOpen = query ? true : (openState[group.key] ?? false)

        const handleCheckAllGroup = (checked: boolean) => {
          if (!onChange) return
          const groupIds = new Set(availablePermissions.map((p) => p.value))
          if (checked) {
            const next = Array.from(new Set([...selectedPermissionIds, ...groupIds]))
            onChange(next)
          } else {
            const next = selectedPermissionIds.filter((id) => !groupIds.has(id))
            onChange(next)
          }
        }

        return (
          <details
            key={group.key}
            className="ui-access-group"
            data-access-group
            data-selected={groupSelectedCount > 0 ? '' : undefined}
            open={isOpen}
          >
            <summary
              className="ui-access-summary"
              onClick={(e) => {
                if (query) return // keep open during search
                e.preventDefault()
                toggleGroupOpen(group.key)
              }}
            >
              <Glyph name="chevron-right" />
              <span className="ui-access-module" id={`perm-${group.key}-title`}>
                {group.module}
              </span>
              <span className="ui-access-count">
                {groupSelectedCount} of {group.permissions.length} selected
              </span>
            </summary>
            <div className="ui-access-body">
              <label className="ui-access-all" htmlFor={`perm-${group.key}-all`}>
                <ChoiceInput
                  type="checkbox"
                  id={`perm-${group.key}-all`} data-check-all={`perm-${group.key}`}
                  checked={allGroupChecked}
                  onChange={(e) => handleCheckAllGroup(e.target.checked)}
                />
                <span>{t('access.select_all_in')}{' '}{group.module}</span>
              </label>
              <div
                className="ui-access-list"
                role="group"
                aria-labelledby={`perm-${group.key}-title`}
              >
                {filteredPermissions.map((p) => {
                  const isChecked = selectedSet.has(p.value)
                  const inheritedRoles = inheritedMap.get(p.value)
                  const isInherited = Boolean(
                    inheritedRoles && inheritedRoles.length > 0,
                  )

                  return (
                    <label
                      key={p.value}
                      className="ui-access-row"
                      htmlFor={`permission-${p.value}`} data-permission-id={p.value}
                      data-disabled={p.disabled ? 'true' : undefined}
                    >
                      <ChoiceInput
                        type="checkbox"
                        id={`permission-${p.value}`} name="permissions[]"
                        value={p.value}
                        data-check-group={`perm-${group.key}`}
                        checked={isChecked}
                        disabled={p.disabled}
                        onChange={(e) => handleToggle(p.value, e.target.checked)}
                      />
                      <span className="ui-access-text">
                        {/* UX-W2: what the permission allows first, its code as a caption. */}
                        <span className="ui-access-name">{p.description || p.name}</span>
                        <span className="ui-access-hint">
                          <code className="ui-permission-code">{p.name}</code>
                          {p.disabled ? ` · ${t('access.permission_not_held')}` : ''}
                        </span>
                      </span>
                      {isInherited && (
                        <span
                          className="ui-chip"
                          data-tone="secondary"
                          data-inherited=""
                          title={t('access.granted_by_value', { value: inheritedRoles!.join(', ') })}
                        >
                          {t('access.from_role')}
                        </span>
                      )}
                    </label>
                  )
                })}
              </div>
            </div>
          </details>
        )
      })}

      {query && totalVisible === 0 && (
        <EmptyState compact title={t('access.no_permission_matches_your_search')} />
      )}
    </div>
  )
}
