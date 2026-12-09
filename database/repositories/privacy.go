package repositories

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	frameworkdb "github.com/goravel/framework/database/db"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

// ErasedName replaces the name of an erased tenant account.
const ErasedName = "Erased member"

// ErasedEmail is the placeholder address of an erased account; it is unique
// per account and can never receive mail.
func ErasedEmail(id uint) string { return fmt.Sprintf("erased-%d@erased.invalid", id) }

// PersonalData exports, erases and reports holds on a tenant account for
// Privacy (core PersonalDataProvider), in the tenant of ctx.
type PersonalData struct{}

func (PersonalData) user(t coredatabase.Tx, id uint) (*entities.MemberUser, error) {
	var rows []entities.MemberUser
	if err := t.Query().Model(&entities.MemberUser{}).Where("id = ?", id).Limit(1).Find(&rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (PersonalData) roles(t coredatabase.Tx, id uint) ([]entities.MemberRole, error) {
	var ids []uint
	if err := t.Query().Model(&entities.MemberRoleUser{}).Where("user_id = ?", id).Pluck("role_id", &ids); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	values := make([]any, 0, len(ids))
	for _, v := range ids {
		values = append(values, v)
	}
	var roles []entities.MemberRole
	err := t.Query().Model(&entities.MemberRole{}).WhereIn("id", values).Order("name").Find(&roles)
	return roles, err
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Export returns the account profile, its roles and its sign-in history.
func (p PersonalData) Export(ctx context.Context, subject corecontracts.PrivacySubject) ([]corecontracts.PersonalDataFile, error) {
	id := subject.AccountID()
	if id == 0 {
		return nil, corecontracts.ErrPersonalDataUnsupported
	}
	t, err := coredatabase.Scoped(ctx)
	if err != nil {
		return nil, err
	}
	user, err := p.user(t, id)
	if err != nil || user == nil {
		return nil, err
	}
	roles, err := p.roles(t, id)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, r := range roles {
		names = append(names, r.Name)
	}
	created := user.CreatedAt
	profile := map[string]any{"id": user.ID, "name": user.Name, "email": user.Email, "status": user.Status, "created_at": stamp(&created),
		"last_sign_in_at": stamp(user.LastSignInAt), "email_verified_at": stamp(user.EmailVerifiedAt), "password_changed_at": stamp(user.PasswordChangedAt),
		"two_step_enabled": user.MfaEnabledAt != nil, "roles": names}
	var sessions []entities.MemberAccountSession
	if err := t.Query().Model(&entities.MemberAccountSession{}).Where("user_id = ?", id).Order("created_at DESC").Find(&sessions); err != nil {
		return nil, err
	}
	history := []map[string]any{}
	for _, s := range sessions {
		row := map[string]any{"device": s.Device, "address": s.Address, "started_at": time.UnixMilli(s.CreatedAt).UTC().Format(time.RFC3339),
			"last_seen_at": time.UnixMilli(s.LastSeenAt).UTC().Format(time.RFC3339)}
		if s.EndedAt != nil {
			row["ended_at"] = time.UnixMilli(*s.EndedAt).UTC().Format(time.RFC3339)
		}
		history = append(history, row)
	}
	a, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(history, "", "  ")
	if err != nil {
		return nil, err
	}
	files := []corecontracts.PersonalDataFile{{Name: "account.json", MediaType: "application/json", Data: a}, {Name: "sign-ins.json", MediaType: "application/json", Data: b}}
	if user.AvatarVersion != "" {
		avatar, err := (AccountStore{}).Avatar(ctx, id, user.AvatarVersion)
		if err != nil {
			return nil, err
		}
		extension := ".png"
		if avatar.MediaType == "image/jpeg" {
			extension = ".jpg"
		}
		files = append(files, corecontracts.PersonalDataFile{Name: "avatar" + extension, MediaType: avatar.MediaType, Data: avatar.Data})
	}
	return files, nil
}

// Holds reports the tenant owner: ownership moves to someone else before
// the owner's account can be erased.
func (p PersonalData) Holds(ctx context.Context, subject corecontracts.PrivacySubject) ([]corecontracts.PersonalDataHold, error) {
	id := subject.AccountID()
	if id == 0 {
		return nil, corecontracts.ErrPersonalDataUnsupported
	}
	t, err := coredatabase.Scoped(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := p.roles(t, id)
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		if r.Name == "owner" {
			return []corecontracts.PersonalDataHold{{Code: "access.privacy_hold_owner", Count: 1}}, nil
		}
	}
	return nil, nil
}

// Erase anonymises the account in both modes: the record stays so that
// references elsewhere keep pointing at one (now anonymous) account. Its
// name and address are replaced, it is deactivated with an unusable
// password (which revokes every session through the credential stamp), and
// its grants, sign-in history and pending tokens are removed. Repeating it
// changes nothing.
func (p PersonalData) Erase(ctx context.Context, subject corecontracts.PrivacySubject, mode string) (corecontracts.PersonalDataReport, error) {
	defer grantsChanged(ctx)
	id := subject.AccountID()
	if id == 0 {
		return corecontracts.PersonalDataReport{}, corecontracts.ErrPersonalDataUnsupported
	}
	report := corecontracts.PersonalDataReport{Mode: corecontracts.PrivacyAnonymise, Codes: []string{"access.privacy_account_anonymised"}}
	if mode == corecontracts.PrivacyDelete {
		report.Codes = append(report.Codes, "access.privacy_account_retained")
	}
	t, err := coredatabase.Scoped(ctx)
	if err != nil {
		return report, err
	}
	user, err := p.user(t, id)
	if err != nil || user == nil {
		return report, err
	}
	report.Retained = 1
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return report, err
	}
	hash, err := facades.Hash().Make(hex.EncodeToString(secret))
	if err != nil {
		return report, err
	}
	err = t.Transaction(func(tx coredatabase.Tx) error {
		if _, err := tx.Table("member_users").Where("id = ?", id).Update("status", frameworkdb.Raw("status")); err != nil {
			return err
		}
		removed := 0
		for _, model := range []ownedRow{&entities.MemberRoleUser{}, &entities.MemberPermissionUser{}, &entities.MemberAccountSession{}, &entities.MemberAccountToken{}, &entities.MemberAccountAvatar{}, &entities.MemberPersonAccount{}} {
			res, err := tx.Query().Model(model).Where("user_id = ?", id).Delete(model)
			if err != nil {
				return err
			}
			removed += int(res.RowsAffected)
		}
		report.Records = removed
		if user.Email == ErasedEmail(id) && user.Name == ErasedName && user.Status == domain.StatusInactive && user.AvatarVersion == "" {
			return nil
		}
		now := time.Now().UTC()
		if _, err := tx.Table("member_users").Where("id = ?", id).Update(map[string]any{"name": ErasedName, "email": ErasedEmail(id),
			"password": hash, "status": domain.StatusInactive, "avatar_version": "", "password_changed_at": now, "updated_at": now}); err != nil {
			return err
		}
		report.Records++
		return nil
	})
	return report, err
}
