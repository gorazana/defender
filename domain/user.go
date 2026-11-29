package domain

import (
	"time"

	coredomain "github.com/gorazana/core/domain"
)

// Account statuses. Only active accounts can sign in or hold effective grants.
const (
	StatusActive   = "active"
	StatusInactive = "inactive"
	// StatusInvited accounts wait for their owner to accept an invitation
	// and choose a password; they cannot sign in.
	StatusInvited = "invited"
)

type User struct {
	coredomain.Base
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	AvatarVersion string     `json:"-"`
	PasswordHash  string     `json:"-"`
	Status        string     `json:"status"`
	LastSignInAt  *time.Time `json:"last_sign_in_at,omitempty"`
	// EmailVerifiedAt is set when the person followed a verification or
	// reset link sent to Email.
	EmailVerifiedAt   *time.Time `json:"email_verified_at,omitempty"`
	PasswordChangedAt *time.Time `json:"-"`
	// PasswordChangeRequired is set when someone else chose the password
	// (a generated temporary password); the person must choose their own
	// before using anything else.
	PasswordChangeRequired bool `json:"-"`
	// TwoFactorAt is when two-step verification was turned on.
	TwoFactorAt *time.Time   `json:"-"`
	Roles       []Role       `json:"roles,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
}

// Active reports whether the account may sign in. Records stored before
// statuses existed have no status and remain active.
func (u *User) Active() bool {
	return u != nil && (u.Status == "" || u.Status == StatusActive)
}

// ValidStatus reports whether status is a known account status.
func ValidStatus(status string) bool {
	return status == StatusActive || status == StatusInactive
}

// HasLocalCredential excludes invited/unset and externally provisioned accounts
// until a supported password setup or reset writes their real local hash.
func (u *User) HasLocalCredential() bool {
	return u != nil && u.PasswordHash != "" && u.PasswordHash != "!external-only"
}

func (u *User) ExternalOnly() bool {
	return u != nil && u.PasswordHash == "!external-only"
}
