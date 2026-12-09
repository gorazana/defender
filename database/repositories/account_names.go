package repositories

import (
	"context"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

// accountNameReader reads only the identity columns of accounts (PERF-F5).
// The methods are unexported reads, so they need no grantsChanged.
type accountNameReader interface {
	accountNames(ctx context.Context, ids []uint) ([]domain.User, error)
}

// accountEmailReader reads the identity columns of the accounts with these
// lowercased addresses (PERF-F16b), ordered like Search (name, then ID).
type accountEmailReader interface {
	accountsByEmail(ctx context.Context, emails []string) ([]domain.User, error)
}

var (
	_ accountNameReader                    = (*MemberUsers)(nil)
	_ accountNameReader                    = (*Users)(nil)
	_ accountEmailReader                   = (*MemberUsers)(nil)
	_ accountEmailReader                   = (*Users)(nil)
	_ corecontracts.WorkspaceActorNames    = (*WorkspaceActors)(nil)
	_ corecontracts.WorkspaceActorsByEmail = (*WorkspaceActors)(nil)
)

// nameColumns are the only columns a names read selects (never a password).
var nameColumns = []string{"id", "name", "email", "status"}

const namesBatch = 500

// accountNames reads the tenant's accounts with these IDs, 500 per
// statement.
func (r *MemberUsers) accountNames(ctx context.Context, ids []uint) ([]domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	ids = memberUnique(ids)
	out := make([]domain.User, 0, len(ids))
	for start := 0; start < len(ids); start += namesBatch {
		var rows []entities.MemberUser
		chunk := ids[start:min(start+namesBatch, len(ids))]
		if err := r.db.Query().Model(&entities.MemberUser{}).Select(nameColumns...).WhereIn("id", anyIDs(chunk)).Find(&rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			out = append(out, mappers.MemberUserToDomain(row))
		}
	}
	return out, nil
}

// accountNames reads the landlord accounts with these IDs, 500 per
// statement.
func (r *Users) accountNames(ctx context.Context, ids []uint) ([]domain.User, error) {
	ids = memberUnique(ids)
	out := make([]domain.User, 0, len(ids))
	for start := 0; start < len(ids); start += namesBatch {
		var rows []entities.User
		chunk := ids[start:min(start+namesBatch, len(ids))]
		if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.User{}).Select(nameColumns...).WhereIn("id", anyIDs(chunk)).Find(&rows); err != nil {
			return nil, err
		}
		for i := range rows {
			out = append(out, *mappers.UserToDomain(&rows[i]))
		}
	}
	return out, nil
}

// Names answers like Find for many accounts in one read per 500 IDs:
// unknown and inactive accounts and ID 0 are absent.
func (a *WorkspaceActors) Names(ctx context.Context, ids []uint) (map[uint]corecontracts.WorkspaceActorName, error) {
	out := map[uint]corecontracts.WorkspaceActorName{}
	wanted := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			wanted = append(wanted, id)
		}
	}
	if len(wanted) == 0 {
		return out, nil
	}
	directory, err := workspaceUsers(ctx, a.users)
	if err != nil {
		return out, err
	}
	var users []domain.User
	if reader, ok := directory.(accountNameReader); ok {
		users, err = reader.accountNames(ctx, wanted)
	} else {
		users, err = directory.GetMany(ctx, memberUnique(wanted))
	}
	if err != nil {
		return out, err
	}
	for _, user := range users {
		if user.Active() {
			out[user.ID] = corecontracts.WorkspaceActorName{ID: user.ID, Name: user.Name, Email: user.Email}
		}
	}
	return out, nil
}

func anyStrings(values []string) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		out = append(out, v)
	}
	return out
}

// normalEmails lowercases and trims addresses, dropping empty and repeated
// ones.
func normalEmails(emails []string) []string {
	seen := make(map[string]bool, len(emails))
	out := make([]string, 0, len(emails))
	for _, email := range emails {
		email = strings.ToLower(strings.TrimSpace(email))
		if email != "" && !seen[email] {
			seen[email] = true
			out = append(out, email)
		}
	}
	return out
}

// accountsByEmail reads the tenant's accounts with these addresses (whole
// address, case-insensitive), 500 per statement. It never falls back to the
// landlord tables without a tenant scope.
func (r *MemberUsers) accountsByEmail(ctx context.Context, emails []string) ([]domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	emails = normalEmails(emails)
	out := make([]domain.User, 0, len(emails))
	for start := 0; start < len(emails); start += namesBatch {
		var rows []entities.MemberUser
		chunk := emails[start:min(start+namesBatch, len(emails))]
		if err := r.db.Query().Model(&entities.MemberUser{}).Select(nameColumns...).WhereIn("LOWER(email)", anyStrings(chunk)).Order("name ASC").Order("id ASC").Find(&rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			out = append(out, mappers.MemberUserToDomain(row))
		}
	}
	return out, nil
}

// accountsByEmail reads the landlord accounts with these addresses, 500 per
// statement.
func (r *Users) accountsByEmail(ctx context.Context, emails []string) ([]domain.User, error) {
	emails = normalEmails(emails)
	out := make([]domain.User, 0, len(emails))
	for start := 0; start < len(emails); start += namesBatch {
		var rows []entities.User
		chunk := emails[start:min(start+namesBatch, len(emails))]
		if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.User{}).Select(nameColumns...).WhereIn("LOWER(email)", anyStrings(chunk)).Order("name ASC").Order("id ASC").Find(&rows); err != nil {
			return nil, err
		}
		for i := range rows {
			out = append(out, *mappers.UserToDomain(&rows[i]))
		}
	}
	return out, nil
}

// FindEachByEmail answers like FindByEmail for many addresses in one read
// per 500: the first account (by name, then ID) whose address matches the
// whole address ignoring case, present only when it is active.
func (a *WorkspaceActors) FindEachByEmail(ctx context.Context, emails []string) (map[string]corecontracts.WorkspaceActorName, error) {
	out := map[string]corecontracts.WorkspaceActorName{}
	wanted := normalEmails(emails)
	if len(wanted) == 0 {
		return out, nil
	}
	directory, err := workspaceUsers(ctx, a.users)
	if err != nil {
		return out, err
	}
	reader, ok := directory.(accountEmailReader)
	if !ok {
		var first error
		for _, email := range wanted {
			actor, err := a.FindByEmail(ctx, email)
			if err != nil {
				if first == nil {
					first = err
				}
				continue
			}
			if actor != nil {
				out[email] = corecontracts.WorkspaceActorName{ID: actor.ID, Name: actor.Name, Email: actor.Email}
			}
		}
		return out, first
	}
	users, err := reader.accountsByEmail(ctx, wanted)
	if err != nil {
		return out, err
	}
	for _, email := range wanted {
		for _, user := range users {
			if !strings.EqualFold(user.Email, email) {
				continue
			}
			// The first match decides, as in FindByEmail: an inactive
			// account hides the address (Find returns nil for it).
			if user.Active() {
				out[email] = corecontracts.WorkspaceActorName{ID: user.ID, Name: user.Name, Email: user.Email}
			}
			break
		}
	}
	return out, nil
}
