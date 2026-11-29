package security

import (
	"errors"
	"runtime"
	"strings"
	"time"

	contractshash "github.com/goravel/framework/contracts/hash"
)

// ErrHashingBusy reports that no hashing slot became free in time.
var ErrHashingBusy = errors.New("password hashing is busy; try again shortly")

// hashSlots bounds concurrent password hashing across the process, so a
// flood of sign-in attempts cannot take every CPU from other requests.
var hashSlots = make(chan struct{}, runtime.NumCPU()*2)

const hashWait = 10 * time.Second

// Passwords adapts Goravel hashing. A missing account still pays the configured
// hashing cost instead of returning early and exposing account existence timing.
type Passwords struct {
	hash  contractshash.Hash
	dummy string
	slots chan struct{}
	wait  time.Duration
}

func NewPasswords(hash contractshash.Hash) (*Passwords, error) {
	dummy, err := hash.Make("dummy-password-for-missing-accounts")
	if err != nil {
		return nil, err
	}
	return &Passwords{hash: hash, dummy: dummy, slots: hashSlots, wait: hashWait}, nil
}

func (p *Passwords) acquire() bool {
	timer := time.NewTimer(p.wait)
	defer timer.Stop()
	select {
	case p.slots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (p *Passwords) release() { <-p.slots }

func (p *Passwords) Make(password string) (string, error) {
	if !p.acquire() {
		return "", ErrHashingBusy
	}
	defer p.release()
	return p.hash.Make(password)
}

// NeedsRehash reports whether hashed was made under another algorithm or cost
// than config/hashing.go now sets. It parses the hash only (no hashing work).
func (p *Passwords) NeedsRehash(hashed string) bool {
	return hashed != "" && p.hash.NeedsRehash(hashed)
}

// Check fails closed when no hashing slot is free in time.
func (p *Passwords) Check(password, hashed string) bool {
	if !p.acquire() {
		return false
	}
	defer p.release()
	// A missing account, or an account without a usable password (the
	// "!external-only" sentinel of SSO-only accounts), is checked against
	// the dummy hash: same work as a real account, never a match (SEC-015).
	usable := hashed != "" && !strings.HasPrefix(hashed, "!")
	value := hashed
	if !usable {
		value = p.dummy
	}
	valid := p.hash.Check(password, value)
	return usable && valid
}
