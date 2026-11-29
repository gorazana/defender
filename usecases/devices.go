package usecases

import (
	"context"
	"errors"
	"time"

	"github.com/gorazana/defender/contracts"
)

// ErrSessionNotFound is returned for a session that is not the person's own
// open session.
var ErrSessionNotFound = errors.New("session not found")

// Devices lists and ends a person's own signed-in sessions.
type Devices struct {
	Store contracts.AccountSessions
	// Current names the session making the request.
	Current func(ctx context.Context) string
	Now     func() time.Time
	// Idle is the session lifetime. When set, Overview first ends the
	// person's entries idle past it, so a browser whose session expired
	// between two pruning runs is never listed as signed in.
	Idle time.Duration
}

func (d *Devices) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

// Overview returns open sessions and recent sign-ins, newest first, and the
// current session's ID.
func (d *Devices) Overview(ctx context.Context, userID uint) (open, history []contracts.AccountSession, current string, err error) {
	if d.Idle > 0 {
		if _, err = d.Store.EndIdle(ctx, userID, IdleBefore(d.now(), d.Idle), d.now()); err != nil {
			return nil, nil, "", err
		}
	}
	if open, err = d.Store.Sessions(ctx, userID, true, 50); err != nil {
		return nil, nil, "", err
	}
	if history, err = d.Store.Sessions(ctx, userID, false, 20); err != nil {
		return nil, nil, "", err
	}
	return open, history, d.Current(ctx), nil
}

// Revoke ends one of the person's other sessions.
func (d *Devices) Revoke(ctx context.Context, userID uint, id string) error {
	if id == "" || id == d.Current(ctx) {
		return ErrSessionNotFound
	}
	ended, err := d.Store.End(ctx, userID, id, contracts.EndedRevoked, d.now())
	if err != nil {
		return err
	}
	if !ended {
		return ErrSessionNotFound
	}
	return nil
}

// RevokeOthers ends every session of the person except the current one.
func (d *Devices) RevokeOthers(ctx context.Context, userID uint) (int, error) {
	current := d.Current(ctx)
	if current == "" {
		return 0, ErrSessionNotFound
	}
	return d.Store.EndAll(ctx, userID, current, contracts.EndedRevoked, d.now())
}
