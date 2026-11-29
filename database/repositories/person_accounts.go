package repositories

import (
	"context"
	"time"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
)

// PersonAccounts stores the accounts created for people
// (access_person_accounts) in the tenant of the context.
type PersonAccounts struct{}

var _ contracts.PersonAccounts = PersonAccounts{}

func (PersonAccounts) db(ctx context.Context) (coredatabase.TenantDB, error) {
	return facades.TenantDB(persistenceContext(ctx))
}

func (p PersonAccounts) Find(ctx context.Context, personID string) (contracts.PersonAccount, bool, error) {
	t, err := p.db(ctx)
	if err != nil {
		return contracts.PersonAccount{}, false, err
	}
	var rows []entities.MemberPersonAccount
	if err := t.Model(&entities.MemberPersonAccount{}).Where("person_id = ?", personID).Limit(1).Find(&rows); err != nil {
		return contracts.PersonAccount{}, false, err
	}
	if len(rows) == 0 {
		return contracts.PersonAccount{}, false, nil
	}
	r := rows[0]
	return contracts.PersonAccount{PersonID: r.PersonID, UserID: r.UserID, Email: r.Email, Name: r.Name, Locale: r.Locale, RoleKeys: r.RoleKeys, CreatedBy: r.CreatedBy}, true, nil
}

func (p PersonAccounts) Save(ctx context.Context, record contracts.PersonAccount) error {
	t, err := p.db(ctx)
	if err != nil {
		return err
	}
	return t.Create(&entities.MemberPersonAccount{TenantColumn: coredatabase.TenantColumn{TenantID: t.TenantID}, PersonID: record.PersonID, UserID: record.UserID,
		Email: record.Email, Name: record.Name, Locale: record.Locale, RoleKeys: record.RoleKeys, CreatedBy: record.CreatedBy, CreatedAt: time.Now().UTC()})
}

func (p PersonAccounts) Delete(ctx context.Context, personID string) error {
	t, err := p.db(ctx)
	if err != nil {
		return err
	}
	_, err = t.Model(&entities.MemberPersonAccount{}).Where("person_id = ?", personID).Delete(&entities.MemberPersonAccount{})
	return err
}
