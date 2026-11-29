package migrations

import (
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

// AddGrantIndexes indexes the second key column of each grant pivot. The
// composite primary keys lead with role_id/permission_id, so lookups by user
// or role (every sign-in, Gate check and user load) could not use them.
type AddGrantIndexes struct{}

func (*AddGrantIndexes) Signature() string { return "20261116000000_add_access_grant_indexes" }

var grantIndexes = []struct {
	table   string
	columns []string
}{
	{"role_user", []string{"user_id"}},
	{"permission_user", []string{"user_id"}},
	{"permission_role", []string{"role_id"}},
}

func (*AddGrantIndexes) Up() error {
	for _, index := range grantIndexes {
		if err := coredatabase.EnsureIndexes(facades.Schema(), index.table, index.columns); err != nil {
			return err
		}
	}
	return nil
}

func (*AddGrantIndexes) Down() error {
	for _, index := range grantIndexes {
		if err := coredatabase.DropIndexes(facades.Schema(), index.table, index.columns); err != nil {
			return err
		}
	}
	return nil
}
