package contracts

import "context"

// PersonAccount is an account created for a person through the core
// MemberAccounts port, with the request it was created from (RoleKeys is
// the sorted, comma-separated role machine names).
type PersonAccount struct {
	PersonID  string
	UserID    uint
	Email     string
	Name      string
	Locale    string
	RoleKeys  string
	CreatedBy uint
}

// PersonAccounts keeps those records for the tenant of the context
// (access_person_accounts). Deleting the account deletes its record.
type PersonAccounts interface {
	Find(ctx context.Context, personID string) (PersonAccount, bool, error)
	Save(ctx context.Context, record PersonAccount) error
	Delete(ctx context.Context, personID string) error
}
