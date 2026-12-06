package contracts

import (
	"context"
)

// ExternalStore owns atomic account/role/link writes in one resolved realm.
type ExternalStore interface {
	Resolve(context.Context, VerifiedExternalIdentity, ExternalProviderPolicy, bool) (ExternalSignIn, error)
	Links(context.Context, uint) ([]ExternalLink, error)
	Unlink(context.Context, uint, string, string, bool) error
	Policy(context.Context) (SSOPolicy, error)
	SavePolicy(context.Context, SSOPolicy) error
	Erase(context.Context, uint) error
}

// PasswordPolicy applies to ordinary credential sign-in, registration and invitation establishment.
type PasswordPolicy interface {
	PasswordAllowed(context.Context, uint) error
}
