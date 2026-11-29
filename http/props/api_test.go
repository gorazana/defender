package props

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/domain"
)

func sameAPIJSON(t *testing.T, actual, previous any) {
	t.Helper()
	got, err := json.Marshal(actual)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("wire bytes changed:\n%s\n%s", got, want)
	}
}

func TestAccountAPIResponsesPreserveExistingWireBytes(t *testing.T) {
	at := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	user := &domain.User{Base: coredomain.Base{ID: (1 << 62) - 1, CreatedAt: at}, Name: "Ada <script>", Email: "ada@example.test", PasswordHash: "synthetic-hidden-verifier", Status: domain.StatusActive,
		LastSignInAt: &at, EmailVerifiedAt: &at, PasswordChangedAt: &at, TwoFactorAt: &at,
		Roles: []domain.Role{{Base: coredomain.Base{ID: 8}, Name: "reader", DisplayName: "Équipe", Permissions: []domain.Permission{{Base: coredomain.Base{ID: 9}, Name: "directory.people.view", Module: "directory"}}}}}
	for _, route := range []string{"/api/register", "/api/logout", "/api/forgot-password", "/api/reset-password/{token}"} {
		t.Run(route, func(t *testing.T) {
			sameAPIJSON(t, APIMessage{Message: "Check your email & continue"}, map[string]any{"message": "Check your email & continue"})
		})
	}
	for _, route := range []string{"/api/login", "/api/login/two-factor"} {
		t.Run(route, func(t *testing.T) {
			sameAPIJSON(t, APIAuthentication{Data: user, Message: "Signed in"}, map[string]any{"message": "Signed in", "data": user})
		})
	}
	t.Run("/api/me", func(t *testing.T) { sameAPIJSON(t, APICurrentUser{Data: user}, map[string]any{"data": user}) })
	t.Run("/api/login 202", func(t *testing.T) {
		sameAPIJSON(t, APITwoFactorRequired{Message: "Enter your code", TwoFactor: "/login/two-factor"}, map[string]any{"two_factor": "/login/two-factor", "message": "Enter your code"})
	})
	encoded, err := json.Marshal(APICurrentUser{Data: user})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"id":4611686018427387903`)) {
		t.Fatalf("existing numeric ID changed: %s", encoded)
	}
	for _, secret := range []string{"synthetic-hidden-verifier", "password_hash", "password_changed_at", "two_factor_at"} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatalf("private field %q exposed: %s", secret, encoded)
		}
	}
}
