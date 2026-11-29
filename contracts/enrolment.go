package contracts

import (
	"context"
	"github.com/gorazana/defender/domain"
)

// EnrolmentAuthorization authorizes only initial MFA setup after a recent,
// verified external sign-in. It never authorizes existing MFA management.
// Remember is called only after the native session has successfully signed in.
// Consume must reject replay; Available is a read-only presentation hint.
type EnrolmentAuthorization interface {
	Remember(context.Context, *domain.User) error
	Available(context.Context, *domain.User) bool
	Consume(context.Context, *domain.User) bool
}
