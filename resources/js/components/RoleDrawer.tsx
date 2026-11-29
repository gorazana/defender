import { DrawerSection, DrawerSectionHeader, DrawerActions, RecordList, EmptyState, InlineFeedback } from "@core/components"
import { t } from '@core/lib/i18n'
import React from 'react'
import { Link, router } from '@inertiajs/react'
import {
  Drawer,
  Button,
  Field,
  ManagedChoice,
  Textarea,
  Avatar,
  Callout,
  DescriptionList,
  useConfirm,
} from '@core/components'
import { usePageForm } from '@core/lib'
import { formatDate } from '@core/lib/format'
import type { RoleDrawer as RoleDrawerType } from '../types/generated'
import { PermissionList } from './PermissionList'

export interface RoleDrawerProps {
  drawer: RoleDrawerType
}

export function RoleDrawer({ drawer }: RoleDrawerProps) {
  const confirm = useConfirm()

  if (drawer.kind === 'view' && drawer.role) {
    const role = drawer.role

    const handleDelete = async () => {
      const confirmed = await confirm({
        title: t('access.delete_name', { name: role.name }),
        message: `Delete the ${role.name} role? It is removed from ${role.member_total} ${
          role.member_total === 1 ? 'account' : 'accounts'
        }. This can’t be undone.`,
        confirmLabel: t('access.delete_role'),
        intent: 'danger',
      })
      if (confirmed) {
        router.post(
          role.delete_action,
          { return: drawer.close_url },
          { preserveScroll: true }
        )
      }
    }

    return (
      <Drawer
        title={drawer.title}
        subtitle={drawer.subtitle || t('access.no_description_yet')}
        closeUrl={drawer.close_url}
        glyph="roles"
        tone="secondary"
        footer={
          <>
            <DrawerActions start>
              {role.can_delete && (
                <Button
                  emphasis="ghost"
                  intent="danger"
                  glyph="delete"
                  onClick={handleDelete}
                >
                  {t('access.delete_role')}
                </Button>
              )}
            </DrawerActions>
            <Button emphasis="normal" href={drawer.close_url}>
              {t('access.close')}
            </Button>
            {role.can_edit && (
              <Button emphasis="solid" glyph="edit" href={role.edit_url}>
                {t('access.edit_role')}
              </Button>
            )}
          </>
        }
      >
        {!role.manageable && (
          <Callout
            tone="info"
            title={t('access.read_only')}
            message={t('access.this_role_includes_access_your_account')}
          />
        )}

        <DrawerSection aria-labelledby="role-facts">
          <h3 className="ui-sr-only" id="role-facts">
            {t('access.role_details')}
          </h3>
          <DescriptionList
            items={[
              {
                term: t('access.machine_name'),
                value: <code>{role.slug}</code>,
              },
              {
                term: t('access.members'),
                value: role.member_total,
              },
              {
                term: t('access.permissions'),
                value: role.permission_total,
              },
              {
                term: t('access.last_updated'),
                value: role.updated_at ? formatDate(role.updated_at) : '—',
              },
            ]}
          />
        </DrawerSection>

        <DrawerSection aria-labelledby="role-members">
          <DrawerSectionHeader glyph="people" titleId="role-members" title={<>{t('access.members')}</>} description={<>{t('access.role_holders_count', { count: role.member_total })}</>} />
          {role.members && role.members.length > 0 ? (
            <>
              <RecordList className="ui-people" rows={role.members} rowKey={m=>m.view_url} renderRow={m=>(
                    <Link className="ui-identity" href={m.view_url}>
                      <Avatar name={m.name} size="sm" shape="tile" />
                      <span className="ui-identity-text">
                        <span className="ui-identity-name">{m.name}</span>
                        <span className="ui-identity-meta">{m.email}</span>
                      </span>
                    </Link>
              )} />
              <Link className="ui-panel-link" href={role.members_link}>
                {role.more_members
                  ? t('access.view_all_member_total_members', { member_total: role.member_total })
                  : t('access.open_in_the_user_directory')}
              </Link>
            </>
          ) : (
            <EmptyState compact title={t('access.nobody_holds_this_role_yet')} />
          )}
        </DrawerSection>

        <DrawerSection aria-labelledby="role-permissions">
          <DrawerSectionHeader glyph="lock" titleId="role-permissions" title={<>{t('access.permissions')}</>} description={<>{t('access.what_every_member_of_this_role')}</>} />
          {role.grouped && role.grouped.length > 0 ? (
            <PermissionList groups={role.grouped} readOnly={true} />
          ) : (
            <EmptyState compact title={t('access.this_role_grants_no_permissions_yet')} />
          )}
        </DrawerSection>
      </Drawer>
    )
  }

  // Form drawer (Create or Edit)
  return <RoleFormDrawer key={drawer.action ?? 'role-create'} drawer={drawer} />
}

function RoleFormDrawer({ drawer }: { drawer: RoleDrawerType }) {
  const form = usePageForm({
    name: drawer.form?.name ?? '',
    display_name: drawer.form?.display_name ?? '',
    description: drawer.form?.description ?? '',
    // Exact decimal strings: tenant permission IDs exceed 2^53.
    permissions: drawer.form?.permission_values ?? [],
    return: drawer.return_url ?? drawer.close_url,
  })

  // Display labels never become stored values through an unrelated edit.
  // Once a field is edited, keep the reader's exact text, even if it matches
  // the original default again.
  const [edited, setEdited] = React.useState({ displayName: false, description: false })
  const [selectedPreset, setSelectedPreset] = React.useState('')
  const displayName = !edited.displayName && form.data.display_name === drawer.form?.display_name
    ? drawer.form?.display_name_label ?? form.data.display_name
    : form.data.display_name
  const description = !edited.description && form.data.description === drawer.form?.description
    ? drawer.form?.description_label ?? form.data.description
    : form.data.description

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (drawer.action) {
      form.post(drawer.action)
    }
  }

  const accessError =
    (form.errors as Record<string, string | undefined>).access || form.errors.permissions

  return (
    <Drawer
      title={drawer.title}
      subtitle={drawer.subtitle}
      closeUrl={drawer.close_url}
      glyph="roles"
      tone="secondary"
      footer={
        <>
          <Button emphasis="normal" href={drawer.close_url}>
            {t('access.cancel')}
          </Button>
          <Button
            emphasis="solid"
            type="submit"
            form="role-form"
            isBusy={form.processing}
            busy={t('access.saving')}
            glyph="save"
          >
            {drawer.creating ? t('access.create_role') : t('access.save_changes')}
          </Button>
        </>
      }
    >
      <form
        className="ui-form"
        id="role-form"
        method="post"
        onSubmit={handleSubmit}
        noValidate
      >
        {drawer.creating && drawer.presets && drawer.presets.length > 0 && (
          <DrawerSection aria-label={t('access.role_preset_start')}>
            <ManagedChoice
              id="role-preset"
              name="role-preset"
              label={t('access.role_preset_start')}
              value={selectedPreset}
              help={t('access.role_preset_help')}
              options={[
                { value: '', label: t('access.role_preset_choose') },
                ...drawer.presets.map((preset) => ({ value: preset.key, label: preset.label, description: t('access.permissions_count', {count:preset.permission_values.length}) })),
              ]}
              onChange={next => {
                setSelectedPreset(next)
                const preset = drawer.presets?.find((item) => item.key === next)
                if (!preset) return
                setEdited((current) => ({ ...current, displayName: true }))
                form.setData((current) => ({
                  ...current,
                  name: !current.name || current.name === selectedPreset ? preset.key : current.name,
                  display_name: preset.label,
                  permissions: [...preset.permission_values],
                }))
              }}
            />
          </DrawerSection>
        )}
        <DrawerSection aria-labelledby="role-details">
          <h3 className="ui-sr-only" id="role-details">
            {t('access.details')}
          </h3>
          <div className="ui-form-grid">
            <Field
              id="display_name"
              name="display_name"
              label={t('access.title')}
              required
              value={displayName}
              onChange={(e) => {
                setEdited((current) => ({ ...current, displayName: true }))
                form.setData('display_name', e.target.value)
              }}
              error={form.errors.display_name}
              maxLength={100}
              help={t('access.shown_to_people_for_example_head')}
            />
            <Field
              id="name"
              name="name"
              label={t('access.machine_name')}
              required={drawer.creating}
              readOnly={!drawer.creating}
              value={form.data.name}
              onChange={(e) => form.setData('name', e.target.value)}
              error={form.errors.name}
              maxLength={100}
              pattern="[a-z][a-z0-9_]{1,99}"
              help={
                drawer.creating
                  ? t('access.lowercase_letters_digits_and_underscores_fixed')
                  : t('access.fixed_because_seeders_and_integrations_refer')
              }
            />
          </div>
          <Textarea
            id="description"
            name="description"
            label={t('access.description')}
            optional
            value={description}
            onChange={(e) => {
              setEdited((current) => ({ ...current, description: true }))
              form.setData('description', e.target.value)
            }}
            error={form.errors.description}
            maxLength={255}
            rows={2}
          />
        </DrawerSection>

        <DrawerSection
          id="access"
          tabIndex={-1}
          aria-labelledby="role-access-title"
        >
          <DrawerSectionHeader glyph="lock" titleId="role-access-title" title={<>{t('access.permissions')}</>} description={<>{t('access.members_of_this_role_can_do')}</>} />
          {accessError && (
            <InlineFeedback error>{accessError}</InlineFeedback>
          )}
          <PermissionList
            groups={drawer.permission_groups ?? []}
            selectedPermissionIds={form.data.permissions}
            onChange={(ids) => form.setData('permissions', ids)}
          />
        </DrawerSection>
      </form>
    </Drawer>
  )
}
