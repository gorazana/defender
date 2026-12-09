package mappers

import (
	"time"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
)

func millis(at time.Time) int64 { return at.UTC().UnixMilli() }

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func AccountTokenToColumns(t contracts.AccountToken) entities.AccountTokenColumns {
	return entities.AccountTokenColumns{ID: t.ID, UserID: t.UserID, Purpose: t.Purpose, Email: t.Email, TokenHash: t.Hash, ExpiresAt: millis(t.ExpiresAt), CreatedAt: millis(t.CreatedAt), Mailed: t.Mailed}
}

func AccountTokenToDomain(c entities.AccountTokenColumns) contracts.AccountToken {
	return contracts.AccountToken{ID: c.ID, UserID: c.UserID, Purpose: c.Purpose, Email: c.Email, Hash: c.TokenHash, ExpiresAt: fromMillis(c.ExpiresAt), CreatedAt: fromMillis(c.CreatedAt), Mailed: c.Mailed}
}

// AccountTokenEntity is the landlord row (tenant 0) or the tenant's row.
func AccountTokenEntity(tenant scope.TenantID, c entities.AccountTokenColumns) any {
	if tenant == 0 {
		return &entities.AccountToken{AccountTokenColumns: c}
	}
	return &entities.MemberAccountToken{Owned: coredatabase.Owned{TenantID: tenant}, AccountTokenColumns: c}
}

// AccountSessionToColumns maps a newly started session (seen when created).
func AccountSessionToColumns(s contracts.AccountSession) entities.AccountSessionColumns {
	at := millis(s.CreatedAt)
	return entities.AccountSessionColumns{ID: s.ID, UserID: s.UserID, Device: s.Device, Address: s.Address, CreatedAt: at, LastSeenAt: at}
}

func AccountSessionToDomain(c entities.AccountSessionColumns) contracts.AccountSession {
	s := contracts.AccountSession{ID: c.ID, UserID: c.UserID, Device: c.Device, Address: c.Address, CreatedAt: fromMillis(c.CreatedAt), LastSeenAt: fromMillis(c.LastSeenAt)}
	if c.EndedAt != nil {
		at := fromMillis(*c.EndedAt)
		s.EndedAt = &at
	}
	if c.EndedReason != nil {
		s.EndedReason = *c.EndedReason
	}
	return s
}

// AccountSessionEntity is the landlord row (tenant 0) or the tenant's row.
func AccountSessionEntity(tenant scope.TenantID, c entities.AccountSessionColumns) any {
	if tenant == 0 {
		return &entities.AccountSession{AccountSessionColumns: c}
	}
	return &entities.MemberAccountSession{Owned: coredatabase.Owned{TenantID: tenant}, AccountSessionColumns: c}
}

// TwoFactorToDomain reports two-step verification as enabled only with a
// secret and an enabling time.
func TwoFactorToDomain(e entities.AccountTwoFactor) contracts.TwoFactorState {
	state := contracts.TwoFactorState{}
	if e.MfaSecret != nil {
		state.Secret = *e.MfaSecret
	}
	if e.MfaLastStep != nil {
		state.LastStep = *e.MfaLastStep
	}
	if e.MfaEnabledAt != nil && !e.MfaEnabledAt.IsZero() && state.Secret != "" {
		at := e.MfaEnabledAt.UTC()
		state.EnabledAt = &at
	}
	return state
}
