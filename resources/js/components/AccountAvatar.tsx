import { Button, FileInput } from '@core/components'
import { usePageForm } from '@core/lib/form'
import { t } from '@core/lib/i18n'

export function AccountAvatar({ uploadURL, removeURL }: { uploadURL: string; removeURL?: string }) {
  const upload = usePageForm<{ avatar: File | null }>({ avatar: null })
  const remove = usePageForm({})
  const processing = upload.processing || remove.processing
  return (
    <div className="ui-account-avatar">
      <form encType="multipart/form-data" onSubmit={(event) => {
        event.preventDefault()
        if (!processing && upload.data.avatar) upload.submit('post', uploadURL, { forceFormData: true, onSuccess: () => upload.reset() })
      }}>
        <FileInput id="account-avatar" name="avatar" label={t('access.avatar_label')} accept="image/png,image/jpeg" help={t('access.avatar_help')} error={upload.errors.avatar} disabled={processing}
          onFiles={(files) => upload.setData('avatar', files[0] ?? null)} />
        <div className="ui-profile-actions">
          <Button type="submit" label={t('access.avatar_upload')} emphasis="secondary" isBusy={upload.processing} disabled={processing || !upload.data.avatar} />
          {removeURL && <Button type="button" label={t('access.avatar_remove')} emphasis="ghost" isBusy={remove.processing} disabled={processing} onClick={() => remove.submit('post', removeURL)} />}
        </div>
      </form>
    </div>
  )
}
