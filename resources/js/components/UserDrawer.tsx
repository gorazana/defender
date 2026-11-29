import { DrawerSection, DrawerSectionHeader, DrawerActions, EmptyState, Callout, DescriptionList } from "@core/components"
import { t } from '@core/lib/i18n'
import React, { useMemo, useState } from 'react'
import { Link, router } from '@inertiajs/react'
import {
  Drawer,
  HelpTip,
  Glyph,
  Field,
  Select,
  Button,
  Checkbox,
  useConfirm,
} from '@core/components'
import { usePageForm } from '@core/lib'
import type { UserDrawer as UserDrawerType } from '../types/generated'
import { ExternalLinks } from './ExternalLinks'
import { PersonRecord } from './PersonRecord'
import { RolePicker } from './RolePicker'
import { PermissionList } from './PermissionList'
import { useApp } from '@core/lib/app'

export interface UserDrawerProps {
  drawer: UserDrawerType
  closeUrl: string
}

export function UserDrawer({ drawer, closeUrl }: UserDrawerProps) {
  const product = useApp()
  const confirm = useConfirm()
  const isView = drawer.kind === 'view'
  const isCreate = drawer.kind === 'create'
  const formProps = drawer.form
  const viewProps = drawer.view

  // Password reset (edit mode): no fields, a generated temporary password.
  const [resetting, setResetting] = useState(false)

  // Main user form state
  const initialRoleIds = useMemo(() => {
    if (!formProps) return []
    return formProps.roleOptions.filter((r) => r.checked).map((r) => r.value)
  }, [formProps])

  const initialPermissionIds = useMemo(() => {
    if (!formProps) return []
    const ids: string[] = []
    formProps.permissionGroups.forEach((group) => {
      group.permissions.forEach((p) => {
        if (p.checked) ids.push(p.value)
      })
    })
    return ids
  }, [formProps])

  // IDs stay exact decimal strings end to end: tenant IDs exceed 2^53, so a
  // JS number would round them and the server would reject the selection.
  const [selectedRoles, setSelectedRoles] = useState<string[]>(initialRoleIds)
  const [selectedPermissions, setSelectedPermissions] =
    useState<string[]>(initialPermissionIds)

  const userForm = usePageForm({
    name: formProps?.name || '',
    email: formProps?.email || '',
    invite: '',
    status: formProps?.status || 'active',
    roles: initialRoleIds,
    permissions: initialPermissionIds,
    return: formProps?.returnUrl || closeUrl,
  })

  // Inherited permissions map computed from selected roles
  const inheritedMap = useMemo(() => {
    const map = new Map<string, string[]>()
    if (!formProps) return map

    const selectedSet = new Set(selectedRoles)
    formProps.roleOptions.forEach((role) => {
      if (selectedSet.has(role.value)) {
        const ids = (role.permissionIds || '')
          .split(' ')
          .map((id) => id.trim())
          .filter((id) => /^[1-9][0-9]*$/.test(id))

        ids.forEach((permId) => {
          const list = map.get(permId) || []
          list.push(role.name)
          map.set(permId, list)
        })
      }
    })
    return map
  }, [formProps, selectedRoles])

  const handleRoleChange = (ids: string[]) => {
    setSelectedRoles(ids)
    userForm.setData('roles', ids)
  }

  const handlePermissionChange = (ids: string[]) => {
    setSelectedPermissions(ids)
    userForm.setData('permissions', ids)
  }

  const handleSubmitUser = (e: React.FormEvent) => {
    e.preventDefault()
    if (!formProps) return
    userForm.setData('roles', selectedRoles)
    userForm.setData('permissions', selectedPermissions)
    userForm.submit('post', formProps.action)
  }

  // PWD-01: the server generates a temporary password, shown once on the
  // users page; the person is signed out everywhere, so confirm first.
  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!formProps?.passwordAction || resetting) return
    const ok = await confirm({
      title: t('access.reset_password'),
      message: t('access.confirm_reset_password', { name: formProps.name }),
      confirmLabel: t('access.reset_password'),
      intent: 'warning',
    })
    if (!ok) return
    setResetting(true)
    router.post(
      formProps.passwordAction,
      { return: formProps.returnUrl || closeUrl },
      { preserveScroll: true, onFinish: () => setResetting(false) },
    )
  }

  const handleDeleteUser = async () => {
    if (!viewProps) return
    const ok = await confirm({
      title: t('access.delete_account'),
      message: t('access.confirm_delete_user', { name: viewProps.name }),
      confirmLabel: t('access.delete_account'),
      intent: 'danger',
    })
    if (ok) {
      router.post(viewProps.deleteAction, { return: closeUrl })
    }
  }

  const handleToggleStatus = async () => {
    if (!viewProps) return
    if (viewProps.active) {
      const ok = await confirm({
        title: t('access.deactivate'),
        message: t('access.deactivate_name_they_are_signed_out', { name: viewProps.name }),
        confirmLabel: t('access.deactivate'),
        intent: 'danger',
      })
      if (ok) {
        router.post(viewProps.statusAction, {
          status: 'inactive',
          return: closeUrl,
        })
      }
    } else {
      router.post(viewProps.statusAction, {
        status: 'active',
        return: closeUrl,
      })
    }
  }

  return (
    <Drawer
      title={drawer.title}
      subtitle={drawer.subtitle}
      closeUrl={drawer.closeUrl || closeUrl}
    >
      {isView && viewProps && (
        <>
          {viewProps.external_links_url && <ExternalLinks url={viewProps.external_links_url} />}
          {!viewProps.manageable && (
            <Callout tone="info" title={t('access.read_only')} message={t('access.this_account_holds_access_your_account')} />
          )}

          <DrawerSection aria-labelledby="user-facts">
            <h3 className="ui-sr-only" id="user-facts">
              {t('access.account_details')}
            </h3>
            <DescriptionList variant="facts" items={[
              {term:t('access.status'),value:viewProps.active?t('access.active_can_sign_in'):t('access.inactive_sign_in_blocked')},
              {term:t('access.last_active'),value:viewProps.lastActive?<time dateTime={viewProps.lastActiveAt||undefined} title={viewProps.lastActiveAt||undefined}>{viewProps.lastActive}</time>:t('access.never_signed_in')},
              {term:t('access.account_created'),value:<time dateTime={viewProps.createdAtIso}>{viewProps.createdAt}</time>},
              {term:t('access.last_updated'),value:<time dateTime={viewProps.updatedAtIso}>{viewProps.updatedAt}</time>},
            ]}/>

          </DrawerSection>

          <DrawerSection aria-labelledby="user-roles">
            <DrawerSectionHeader glyph="roles" titleId="user-roles" title={<>{t('access.roles')}</>} description={<>{t('access.each_role_grants_a_set_of')}</>} />
            {(viewProps.roles ?? []).length > 0 ? (
              <div className="ui-chips">
                {(viewProps.roles ?? []).map((role) => (
                  <span key={role} className="ui-chip">
                    {role}
                  </span>
                ))}
              </div>
            ) : (
              <EmptyState compact title={t('access.no_roles_assigned')} />
            )}
          </DrawerSection>

          {viewProps.person && <PersonRecord person={viewProps.person} name={viewProps.name} returnUrl={closeUrl} />}

          <DrawerSection aria-labelledby="user-access">
            <DrawerSectionHeader glyph="lock" titleId="user-access" title={<>{t('access.effective_access')}</>} description={<>{t('access.everything_this_account_can_do_role')}{' '}
                  {viewProps.directCount} direct{' '}
                  {viewProps.directCount === 1 ? 'grant' : 'grants'}.</>} />
            <PermissionList groups={viewProps.effective ?? []} readOnly />
          </DrawerSection>

          <DrawerActions>
            <DrawerActions start>
              {viewProps.canDelete && (
                <Button
                  type="button"

                  emphasis="ghost"
                  intent="danger"
                  onClick={handleDeleteUser}
                >
                  <Glyph name="delete" />
                  {t('access.delete')}
                </Button>
              )}
              {viewProps.resetTwoFactorAction && (
                <Button
                  type="button"

                  emphasis="ghost"
                  onClick={async () => {
                    const ok = await confirm({
                      title: t('access.reset_two_step_verification'),
                      message: t('access.reset_two_step_verification_for_name', { name: viewProps.name }),
                      confirmLabel: t('access.reset'),
                      intent: 'danger',
                    })
                    if (ok) router.post(viewProps.resetTwoFactorAction!, { return: closeUrl })
                  }}
                >
                  <Glyph name="lock" />
                  {t('access.reset_two_step_verification')}
                </Button>
              )}
              {viewProps.inviteAction && (
                <Button
                  type="button"

                  emphasis="ghost"
                  onClick={() => router.post(viewProps.inviteAction!, { return: closeUrl })}
                >
                  <Glyph name="email" />
                  {t('access.resend_invitation')}
                </Button>
              )}
              {viewProps.canChangeStatus && (
                <Button
                  type="button"

                  emphasis="ghost"
                  onClick={handleToggleStatus}
                >
                  <Glyph name={viewProps.active ? 'ban' : 'check-circle'} />
                  {viewProps.active ? t('access.deactivate') : t('access.activate')}
                </Button>
              )}
            </DrawerActions>
            <Link
              className="ui-button"
              data-emphasis="normal"
              href={drawer.closeUrl || closeUrl}
            >
              {t('access.close')}
            </Link>
            {viewProps.canEdit && (
              <Link
                className="ui-button"
                data-emphasis="solid"
                href={viewProps.editUrl}
              >
                <Glyph name="edit" />
                {t('access.edit_user')}
              </Link>
            )}
          </DrawerActions>
        </>
      )}

      {!isView && formProps && (
        <>
          <form
            data-ui-guide="access.invite.save"
            className="ui-form"
            id="user-form"
            method="post"
            action={formProps.action}
            noValidate
            data-access-form=""
            onSubmit={handleSubmitUser}
          >
            <input type="hidden" name="return" value={formProps.returnUrl} />
            {selectedRoles.map((id) => (
              <input key={id} type="hidden" name="roles[]" value={id} />
            ))}
            {selectedPermissions.map((id) => (
              <input key={id} type="hidden" name="permissions[]" value={id} />
            ))}

            <DrawerSection aria-labelledby="user-details">
              <h3 className="ui-sr-only" id="user-details">
                {t('access.details')}
              </h3>
              <Field
                id="name"
                name="name"
                label={t('access.full_name')}
                value={userForm.data.name}
                required
                maxLength={100}
                autoComplete="off"
                help={t('access.the_name_colleagues_see_across_name', { name: product.name })}
                error={userForm.errors.name}
                onChange={(e) => userForm.setData('name', e.target.value)}
              />

              <Field id="email" name="email" type="email" label={t('access.email_address')} prefixGlyph="email"
                value={userForm.data.email} maxLength={255} required autoComplete="off"
                help={t('access.their_tenant_email_address_they_use')} error={userForm.errors.email}
                onChange={e=>userForm.setData('email',e.target.value)}/>

              {isCreate && formProps.canInvite && (
                <Checkbox
                  name="invite"
                  value="1"
                  label={t('access.invite_by_email')}
                  hint={t('access.they_choose_their_own_password')}
                  checked={userForm.data.invite === '1'}
                  onChange={(e) => userForm.setData('invite', e.target.checked ? '1' : '')}
                />
              )}

              {isCreate && userForm.data.invite !== '1' && (
                <p className="ui-help">
                  {t('access.a_temporary_password_is_generated')}
                </p>
              )}

              {formProps.isSelf ? (
                <p className="ui-help">
                  {t('access.this_is_your_account_ask_another')}
                </p>
              ) : (
                <div className="ui-form-field">
                  <Select
                    id="status"
                    name="status"
                    label={t('access.status')}
                    value={userForm.data.status}
                    options={formProps.statusOptions}
                    error={userForm.errors.status}
                    onChange={(e) =>
                      userForm.setData('status', e.target.value)
                    }
                  />
                  <p className="ui-help" id="status-help">
                    {t('access.controls_whether_this_person_can_sign')}{' '}{product.name}.
                  </p>
                </div>
              )}
            </DrawerSection>

            <DrawerSection
              id="roles"
              aria-labelledby="roles-title"
            >
              <DrawerSectionHeader glyph="roles" titleId="roles-title" title={<>{t('access.roles')}</>} description={<>{t('access.add_one_or_more_roles_to')}</>} />
              <RolePicker
                roles={formProps.roleOptions}
                selectedRoleIds={selectedRoles}
                onChange={handleRoleChange}
                error={userForm.errors.roles as string | undefined}
              />
            </DrawerSection>

            <DrawerSection
              id="access"
              tabIndex={-1}
              aria-labelledby="access-title"
            >
              <DrawerSectionHeader glyph="lock" titleId="access-title" title={<>{t('access.permissions_manage_access')}</>} description={<>{t('access.grant_individual_permissions_on_top_of')}</>} />
              <PermissionList
                groups={formProps.permissionGroups}
                selectedPermissionIds={selectedPermissions}
                onChange={handlePermissionChange}
                inheritedMap={inheritedMap}
              />
            </DrawerSection>
          </form>

          {formProps.passwordAction && (
            <DrawerSection
              id="password"
              tabIndex={-1}
              aria-labelledby="password-title"
            >
              <DrawerSectionHeader glyph="key" titleId="password-title" title={t('access.password')}
                description={t('access.reset_password_help')} help={<HelpTip title={t('access.password')} body={t('access.tip_temporary_password')} />}/>
              <form
                className="ui-form"
                method="post"
                action={formProps.passwordAction}
                onSubmit={handleResetPassword}
                aria-busy={resetting}
              >
                <input
                  type="hidden"
                  name="return"
                  value={formProps.returnUrl}
                />
                <Button
                  label={t('access.reset_password')}
                  type="submit"
                  glyph="key"
                  isBusy={resetting}
                  busy={t('access.resetting')}
                  disabled={resetting}
                />
              </form>
            </DrawerSection>
          )}

          <DrawerActions>
            <Link
              className="ui-button"
              data-emphasis="normal"
              href={drawer.closeUrl || closeUrl}
            >
              {t('access.cancel')}
            </Link>
            <Button

              emphasis="solid"
              type="submit"
              form="user-form"
              busy={t('access.saving')}
              disabled={userForm.processing}
            >
              <Glyph name="save" />
              <span data-submit-label>
                {isCreate ? t('access.create_user') : t('access.save_changes')}
              </span>
            </Button>
          </DrawerActions>
        </>
      )}
    </Drawer>
  )
}
