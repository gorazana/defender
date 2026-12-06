package security

import (
	"context"
	"crypto/rand"
	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"io"
	"net/mail"
	"strings"
	"unicode/utf8"
)

// TenantAccounts implements core/contracts.TenantAccounts. Tenancy calls it
// under the tenant's operation lock with the tenant's scope.Scope.
type TenantAccounts struct {
	Passwords   contracts.PasswordHasher
	Definitions []coresecurity.Permission
	// Random is the source of temporary passwords; nil uses crypto/rand.
	Random io.Reader
}

var _ corecontracts.TenantAccounts = (*TenantAccounts)(nil)

// ProvisionOwner creates the first owner. Without a chosen password (the
// platform tenant page) it generates a temporary one, returned once, and the
// owner must choose their own when they first sign in.
func (a *TenantAccounts) ProvisionOwner(ctx context.Context, input corecontracts.TenantOwnerInput) (uint, string, error) {
	return a.provisionOwner(ctx, input, false)
}

func (a *TenantAccounts) provisionOwner(ctx context.Context, input corecontracts.TenantOwnerInput, invited bool) (uint, string, error) {
	input.Name = coredomain.CleanName(input.Name)
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	parsed, err := mail.ParseAddress(input.Email)
	if err != nil || parsed.Address != input.Email || input.Name == "" || len(input.Name) > 200 || len(input.Email) > 254 {
		return 0, "", corecontracts.ErrInvalidTenantOwner
	}
	temporary := ""
	if input.Password == "" {
		if temporary, err = domain.GenerateTemporaryPassword(a.random()); err != nil {
			return 0, "", err
		}
		input.Password = temporary
	} else if utf8.RuneCountInString(input.Password) < domain.MinPasswordLength || len(input.Password) > domain.MaxPasswordBytes {
		return 0, "", corecontracts.ErrInvalidTenantOwner
	}
	hash, err := a.Passwords.Make(input.Password)
	if err != nil {
		return 0, "", err
	}
	user := &domain.User{Name: input.Name, Email: input.Email, PasswordHash: hash, PasswordChangeRequired: temporary != ""}
	if invited {
		user.Status = domain.StatusInvited
		user.PasswordChangeRequired = false
	}
	id, err := repositories.ProvisionTenantOwner(ctx, a.Definitions, user)
	if err != nil {
		return id, "", err
	}
	if invited {
		temporary = ""
	}
	return id, temporary, nil
}

// ResetOwnerPassword gives the owner a new temporary password, returned once.
func (a *TenantAccounts) ResetOwnerPassword(ctx context.Context) (string, error) {
	temporary, err := domain.GenerateTemporaryPassword(a.random())
	if err != nil {
		return "", err
	}
	hash, err := a.Passwords.Make(temporary)
	if err != nil {
		return "", err
	}
	if _, err := repositories.ResetTenantOwnerPassword(ctx, hash); err != nil {
		return "", err
	}
	return temporary, nil
}

// Owner describes the provisioned owner without any credential.
func (a *TenantAccounts) Owner(ctx context.Context) (corecontracts.TenantOwnerSummary, bool, error) {
	owner, err := repositories.TenantOwner(ctx)
	if err == corecontracts.ErrTenantOwnerMissing {
		return corecontracts.TenantOwnerSummary{}, false, nil
	}
	if err != nil {
		return corecontracts.TenantOwnerSummary{}, false, err
	}
	return corecontracts.TenantOwnerSummary{ID: owner.ID, Name: owner.Name, Email: owner.Email, Status: owner.Status, PasswordChangeRequired: owner.PasswordChangeRequired}, true, nil
}

func (a *TenantAccounts) random() io.Reader {
	if a.Random != nil {
		return a.Random
	}
	return rand.Reader
}
