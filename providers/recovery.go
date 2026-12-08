package providers

import (
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// recovery builds the account link use case for either realm.
func recovery(users contracts.UserRepository, passwords contracts.PasswordHasher) *usecases.Recovery {
	return &usecases.Recovery{Users: users, Passwords: passwords, Mail: security.AccountMail{},
		Tokens: repositories.AccountStore{}, Detach: security.DetachAccountSend, Links: security.Links{}, Audit: security.AuditLink}
}
