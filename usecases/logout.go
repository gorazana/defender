package usecases

import (
	"context"

	"github.com/gorazana/defender/contracts"
)

type Logout struct {
	session contracts.Session
}

func NewLogout(session contracts.Session) *Logout {
	return &Logout{session: session}
}

func (a *Logout) Execute(ctx context.Context) error {
	return a.session.Logout(ctx)
}
