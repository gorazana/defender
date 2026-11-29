package contracts

import (
	"context"
	core "github.com/gorazana/core/contracts"
)

// ExternalStore owns atomic account/role/link writes in one resolved realm.
type ExternalStore interface {
	Resolve(context.Context, core.VerifiedExternalIdentity, core.ExternalProviderPolicy, bool) (core.ExternalSignIn, error)
	Links(context.Context, uint) ([]core.ExternalLink, error)
	Unlink(context.Context, uint, string, string, bool) error
	Policy(context.Context) (core.SSOPolicy, error)
	SavePolicy(context.Context, core.SSOPolicy) error
	Erase(context.Context, uint) error
}

// PasswordPolicy applies to ordinary credential sign-in, registration and invitation establishment.
type PasswordPolicy interface {
	PasswordAllowed(context.Context, uint) error
}
