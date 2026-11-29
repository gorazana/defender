package security

import (
	"testing"
	"time"

	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/domain"
)

func TestExternalEnrolmentProofBindingsAndLifetime(t *testing.T) {
	now := time.Unix(1800000000, 0)
	user := domain.User{Base: coredomain.Base{ID: 7}, Status: domain.StatusActive, PasswordHash: "!external-only"}
	original := enrolmentProof{User: 7, Realm: "tenant:2", Session: "rotated-session", Stamp: "credential-stamp", Nonce: "server-only-random", At: now.Unix()}
	if !original.matches(&user, "tenant:2", "rotated-session", "credential-stamp", now) {
		t.Fatal("fresh proof denied")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*enrolmentProof, *domain.User)
		at     time.Time
	}{
		{"missing", func(p *enrolmentProof, _ *domain.User) { *p = enrolmentProof{} }, now},
		{"wrong user", func(p *enrolmentProof, _ *domain.User) { p.User++ }, now},
		{"wrong tenant", func(p *enrolmentProof, _ *domain.User) { p.Realm = "tenant:3" }, now},
		{"platform", func(p *enrolmentProof, _ *domain.User) { p.Realm = "platform" }, now},
		{"session rotated", func(p *enrolmentProof, _ *domain.User) { p.Session = "old-session" }, now},
		{"credential changed", func(p *enrolmentProof, _ *domain.User) { p.Stamp = "old-stamp" }, now},
		{"password account", func(_ *enrolmentProof, u *domain.User) { u.PasswordHash = "real-local-hash" }, now},
		{"unset credential", func(_ *enrolmentProof, u *domain.User) { u.PasswordHash = "" }, now},
		{"inactive", func(_ *enrolmentProof, u *domain.User) { u.Status = domain.StatusInactive }, now},
		{"already enrolled", func(_ *enrolmentProof, u *domain.User) { u.TwoFactorAt = &now }, now},
		{"expired", func(_ *enrolmentProof, _ *domain.User) {}, now.Add(enrolmentProofLifetime)},
		{"future", func(_ *enrolmentProof, _ *domain.User) {}, now.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, u := original, user
			tc.mutate(&p, &u)
			if p.matches(&u, "tenant:2", "rotated-session", "credential-stamp", tc.at) {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}
