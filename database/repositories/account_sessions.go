package repositories

import (
	"context"
	"time"

	contractsorm "github.com/goravel/framework/contracts/database/orm"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
)

var _ contracts.SessionHousekeeping = AccountStore{}

// Start opens an entry. Retention and idle expiry are applied by the
// access.sessions_prune job (usecases.SessionPruner), not on sign-in.
func (s AccountStore) Start(ctx context.Context, session contracts.AccountSession) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.create(mappers.AccountSessionEntity(r.tenantID(), mappers.AccountSessionToColumns(session)))
}

func (s AccountStore) Touch(ctx context.Context, id string, userID uint, now time.Time) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	var rows []entities.AccountSessionColumns
	if err := r.sessions().Select("last_seen_at").Where("id = ? AND user_id = ? AND ended_at IS NULL", id, userID).Limit(1).Find(&rows); err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	ms := now.UTC().UnixMilli()
	if ms-rows[0].LastSeenAt >= time.Minute.Milliseconds() {
		if _, err := r.sessions().Where("id = ? AND user_id = ? AND ended_at IS NULL", id, userID).Update("last_seen_at", ms); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (s AccountStore) End(ctx context.Context, userID uint, id, reason string, now time.Time) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	res, err := r.sessions().Where("id = ? AND user_id = ? AND ended_at IS NULL", id, userID).
		Update(map[string]any{"ended_at": now.UTC().UnixMilli(), "ended_reason": reason})
	if err != nil {
		return false, err
	}
	return res.RowsAffected == 1, nil
}

func (s AccountStore) EndAll(ctx context.Context, userID uint, keep, reason string, now time.Time) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	res, err := r.sessions().Where("user_id = ? AND ended_at IS NULL AND id <> ?", userID, keep).
		Update(map[string]any{"ended_at": now.UTC().UnixMilli(), "ended_reason": reason})
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected), nil
}

func (s AccountStore) Sessions(ctx context.Context, userID uint, openOnly bool, limit int) ([]contracts.AccountSession, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return nil, err
	}
	query := r.sessions().Where("user_id = ?", userID)
	if openOnly {
		query = query.Where("ended_at IS NULL")
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	var rows []entities.AccountSessionColumns
	if err := query.Order("created_at DESC, id DESC").Limit(limit).Find(&rows); err != nil {
		return nil, err
	}
	out := make([]contracts.AccountSession, 0, len(rows))
	for _, row := range rows {
		out = append(out, mappers.AccountSessionToDomain(row))
	}
	return out, nil
}

func (s AccountStore) EndIdle(ctx context.Context, userID uint, idleBefore, now time.Time) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	res, err := r.sessions().Where("user_id = ? AND ended_at IS NULL AND last_seen_at < ?", userID, idleBefore.UTC().UnixMilli()).
		Update(map[string]any{"ended_at": now.UTC().UnixMilli(), "ended_reason": contracts.EndedExpired})
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected), nil
}

// ExpireIdle ends at most limit open entries of the realm last seen before
// idleBefore. The IDs are read first so each statement stays bounded on
// every driver (neither SQLite nor PostgreSQL limits an UPDATE); the update
// repeats the open/idle condition, so an entry touched meanwhile stays open.
func (s AccountStore) ExpireIdle(ctx context.Context, idleBefore, now time.Time, limit int) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	before := idleBefore.UTC().UnixMilli()
	ids, err := sessionIDs(r.sessions().Where("ended_at IS NULL AND last_seen_at < ?", before), limit)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	res, err := r.sessions().Where("id IN ? AND ended_at IS NULL AND last_seen_at < ?", ids, before).
		Update(map[string]any{"ended_at": now.UTC().UnixMilli(), "ended_reason": contracts.EndedExpired})
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected), nil
}

// PurgeEnded deletes at most limit entries of the realm that ended before
// endedBefore.
func (s AccountStore) PurgeEnded(ctx context.Context, endedBefore time.Time, limit int) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	before := endedBefore.UTC().UnixMilli()
	ids, err := sessionIDs(r.sessions().Where("ended_at IS NOT NULL AND ended_at < ?", before), limit)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	res, err := r.sessions().Where("id IN ? AND ended_at IS NOT NULL AND ended_at < ?", ids, before).Delete()
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected), nil
}

// sessionBatchMax bounds one housekeeping statement (and its IN list).
const sessionBatchMax = 1000

func sessionIDs(query contractsorm.Query, limit int) ([]string, error) {
	if limit <= 0 || limit > sessionBatchMax {
		limit = sessionBatchMax
	}
	var rows []entities.AccountSessionColumns
	if err := query.Select("id").Limit(limit).Find(&rows); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids, nil
}
