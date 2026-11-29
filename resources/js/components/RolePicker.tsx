import { t } from '@core/lib/i18n'
import { useMemo } from 'react'
import { SearchPicker, localSource } from '@core/components'
import type { RoleOptionView } from '../types/generated'

export interface RolePickerProps {
  roles: RoleOptionView[]
  /** Exact decimal role IDs (`RoleOptionView.value`); never JS numbers. */
  selectedRoleIds: string[]
  onChange: (ids: string[]) => void
  error?: string
}

const roleKey = (role: RoleOptionView) => role.value
const roleName = (role: RoleOptionView) => role.name
const roleLocked = (role: RoleOptionView) => role.disabled

const hint = (role: RoleOptionView) =>
  [role.description, t('access.permissions_count', { count: role.permissions }), role.disabled ? t('access.role_includes_access_you_dont_hold') : '']
    .filter(Boolean)
    .join(' · ')

/**
 * Roles as chips chosen from the shared SearchPicker (filtered on the page).
 * Option ids stay `role-option-<exact id>`; the drawer writes roles[] itself.
 */
export function RolePicker({ roles, selectedRoleIds, onChange, error }: RolePickerProps) {
  const search = useMemo(() => localSource(roles.filter(role => !role.disabled), (role) => `${role.name} ${role.description}`), [roles])
  const value = useMemo(
    () => selectedRoleIds.map((id) => roles.find((role) => role.value === id)).filter((role): role is RoleOptionView => !!role),
    [roles, selectedRoleIds],
  )
  return (
    <SearchPicker<RoleOptionView>
      id="role"
      label={t('access.choose_roles')}
      labelHidden
      className="ui-role-picker"
      search={search}
      getKey={roleKey}
      getLabel={roleName}
      isDisabled={roleLocked}
      renderOption={(role) => (
        <span className="ui-search-picker-row" data-role-permissions={role.permissionIds}>
          <span>{role.name}</span>
          <span className="ui-search-picker-hint">{hint(role)}</span>
        </span>
      )}
      multiple checkOptions
      value={value}
      onChange={(next) => onChange(next.map(roleKey))}
      minLength={0}
      delay={0}
      browse
      placeholder={t('access.choose_roles')}
      error={error}
      messages={{ empty: roles.length === 0 ? t('access.no_roles_exist_yet') : undefined, remove: (name) => t('access.remove_name', { name }) }}
    />
  )
}
