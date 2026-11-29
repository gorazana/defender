import { DrawerSection, DrawerSectionHeader, EmptyState } from "@core/components"
import { t } from '@core/lib/i18n'
import { useMemo, useState } from 'react'
import { router } from '@inertiajs/react'
import { Button, SearchPicker, jsonSource, pagedJsonSource, useConfirm } from '@core/components'
import type { UserPerson } from '../types/generated'

type Person = { id: string; name: string; summary?: string }
const people = (body: unknown): Person[] => {
  if (!body || typeof body !== 'object' || !('data' in body) || !Array.isArray(body.data)) throw new Error('search')
  return body.data as Person[]
}

/**
 * The account's person record in the user drawer: a link to it, or
 * "Create person record" and "Link to a person" (people without an
 * account). The server checks every permission again.
 */
export function PersonRecord({ person, name, returnUrl }: { person: UserPerson; name: string; returnUrl: string }) {
  const confirm = useConfirm()
  const [chosen, setChosen] = useState<Person[]>([])
  const search = useMemo(() => (person.searchUrl ? jsonSource(person.searchUrl, people) : null), [person.searchUrl])
  const searchPage = useMemo(() => person.searchUrl ? pagedJsonSource(person.searchUrl, body => ({ rows: people(body), nextPage: (body as { next_page?: number }).next_page })) : undefined, [person.searchUrl])
  const create = async () => {
    if (await confirm({ title: t('access.create_person_record'), message: t('access.create_person_record_body', { name }), confirmLabel: t('access.create_person_record') }))
      router.post(person.createAction!, { return: returnUrl }, { preserveScroll: true })
  }
  const link = () => {
    if (chosen[0]) router.post(person.linkAction!, { person_id: chosen[0].id, return: returnUrl }, { preserveScroll: true })
  }
  return (
    <DrawerSection aria-labelledby="user-person">
      <DrawerSectionHeader glyph="profile" titleId="user-person" title={<>{t('access.person_record')}</>} description={<>{t('access.person_record_help')}</>} />
      {person.linked ? (
        person.url
          ? <Button href={person.url} glyph="profile" label={t('access.open_person_record')} />
          : <EmptyState compact title={t('access.person_record_linked_hidden')} />
      ) : (
        <>
          <EmptyState compact title={t('access.no_person_record')} />
          {search && person.linkAction && (
            <div className="ui-form">
              <SearchPicker<Person> browse minLength={0}
                id="access-find-person"
                label={t('access.find_a_person')}
                search={search} searchPage={searchPage}
                getKey={(p) => p.id}
                getLabel={(p) => p.name}
                renderOption={(p) => (p.summary ? <span>{p.name} · {p.summary}</span> : p.name)}
                value={chosen}
                onChange={(next) => setChosen(next.slice(-1))}
                messages={{ empty: t('access.person_search_empty'), error: t('access.person_search_failed') }}
              />
              <div className="ui-form-actions">
                <Button glyph="members" label={t('access.link_to_a_person')} onClick={link} disabled={chosen.length === 0} />
              </div>
            </div>
          )}
          {person.createAction && (
            <div className="ui-form-actions">
              <Button glyph="add" label={t('access.create_person_record')} onClick={() => { void create() }} />
            </div>
          )}
        </>
      )}
    </DrawerSection>
  )
}
