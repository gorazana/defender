package repositories

import "github.com/gorazana/defender/contracts"

// userOrder maps a directory sort key to whitelisted SQL; unknown keys sort by name.
// "IS NULL" ordering keeps never-signed-in accounts last on SQLite and PostgreSQL.
func userOrder(sort string) string {
	switch sort {
	case contracts.SortNameDesc:
		return "name DESC, id DESC"
	case contracts.SortEmail:
		return "email ASC, id ASC"
	case contracts.SortLastActive:
		return "last_sign_in_at IS NULL, last_sign_in_at DESC, name ASC, id ASC"
	case contracts.SortNewest:
		return "created_at DESC, id DESC"
	default:
		return "name ASC, id ASC"
	}
}
