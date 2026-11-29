package repositories

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
)

var _ contracts.TwoFactors = AccountStore{}

// neverExpires is the expiry stored for recovery codes (year 9999).
const neverExpires = int64(253370764800000)

func (s AccountStore) TwoFactor(ctx context.Context, userID uint) (contracts.TwoFactorState, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return contracts.TwoFactorState{}, err
	}
	var rows []entities.AccountTwoFactor
	if err := r.users().Select("mfa_secret", "mfa_enabled_at", "mfa_last_step").Where("id = ?", userID).Limit(1).Find(&rows); err != nil {
		return contracts.TwoFactorState{}, err
	}
	if len(rows) == 0 {
		return contracts.TwoFactorState{}, contracts.ErrUserNotFound
	}
	return mappers.TwoFactorToDomain(rows[0]), nil
}

func (s AccountStore) EnableTwoFactor(ctx context.Context, userID uint, secret string, step int64, codes []string, at time.Time) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.transaction(func(tx accountRealm) error {
		// Initial enrollment is a compare-and-set, including when two browser
		// sessions already hold pending secrets. Only the winner may install codes.
		result, err := tx.users().Where("id = ? AND mfa_enabled_at IS NULL", userID).Update(map[string]any{"mfa_secret": secret, "mfa_enabled_at": at.UTC(), "mfa_last_step": step})
		if err != nil {
			return err
		}
		if result.RowsAffected != 1 {
			return contracts.ErrTwoFactorEnabled
		}
		return replaceCodes(tx, userID, codes, at)
	})
}

func (s AccountStore) UseTwoFactorStep(ctx context.Context, userID uint, step int64) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	res, err := r.users().Where("id = ? AND COALESCE(mfa_last_step, 0) < ?", userID, step).Update("mfa_last_step", step)
	if err != nil {
		return false, err
	}
	return res.RowsAffected == 1, nil
}

func (s AccountStore) DisableTwoFactor(ctx context.Context, userID uint) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.transaction(func(tx accountRealm) error {
		if _, err := tx.users().Where("id = ?", userID).Update(map[string]any{"mfa_secret": nil, "mfa_enabled_at": nil, "mfa_last_step": 0}); err != nil {
			return err
		}
		_, err := tx.tokens().Where("user_id = ? AND purpose = ?", userID, contracts.TokenRecovery).Delete()
		return err
	})
}

func (s AccountStore) ReplaceRecoveryCodes(ctx context.Context, userID uint, codes []string, at time.Time) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.transaction(func(tx accountRealm) error { return replaceCodes(tx, userID, codes, at) })
}

func replaceCodes(tx accountRealm, userID uint, codes []string, at time.Time) error {
	if _, err := tx.tokens().Where("user_id = ? AND purpose = ?", userID, contracts.TokenRecovery).Delete(); err != nil {
		return err
	}
	for _, hash := range codes {
		var b [12]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		code := entities.AccountTokenColumns{ID: hex.EncodeToString(b[:]), UserID: userID, Purpose: contracts.TokenRecovery, TokenHash: hash, ExpiresAt: neverExpires, CreatedAt: at.UTC().UnixMilli()}
		if err := tx.create(mappers.AccountTokenEntity(tx.tenantID(), code)); err != nil {
			return err
		}
	}
	return nil
}

func (s AccountStore) UseRecoveryCode(ctx context.Context, userID uint, hash string, at time.Time) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	res, err := r.tokens().Where("user_id = ? AND purpose = ? AND token_hash = ? AND used_at IS NULL", userID, contracts.TokenRecovery, hash).Update("used_at", at.UTC().UnixMilli())
	if err != nil {
		return false, err
	}
	return res.RowsAffected == 1, nil
}

func (s AccountStore) RecoveryCodesLeft(ctx context.Context, userID uint) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	n, err := r.tokens().Where("user_id = ? AND purpose = ? AND used_at IS NULL", userID, contracts.TokenRecovery).Count()
	return int(n), err
}
