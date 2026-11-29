package usecases_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

// rehashingHasher reports every stored hash except its own output as stale.
type rehashingHasher struct{ passwordHasher }

func (*rehashingHasher) Make(string) (string, error)  { return "upgraded-hash", nil }
func (*rehashingHasher) NeedsRehash(hash string) bool { return hash != "upgraded-hash" }

type rehashingUsers struct {
	*userRepository
	calls                []string
	current, replacement string
	err                  error
	session              *sessionPort
}

func (r *rehashingUsers) RehashPassword(_ context.Context, id uint, current, replacement string) error {
	if r.session.loginCalls != 0 {
		r.calls = append(r.calls, "after-session")
	}
	r.calls = append(r.calls, "rehash")
	r.current, r.replacement = current, replacement
	return r.err
}

func login(t *testing.T, users *rehashingUsers, hasher interface {
	Make(string) (string, error)
	Check(string, string) bool
	NeedsRehash(string) bool
}) *domain.User {
	t.Helper()
	user, err := usecases.NewLogin(users, hasher, users.session).Execute(context.Background(), usecases.LoginInput{Email: "ada@example.test", Password: "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func TestLoginRehashesAStaleHashBeforeStampingTheSession(t *testing.T) {
	session := &sessionPort{}
	users := &rehashingUsers{userRepository: newUserRepository(existingUser()), session: session}
	user := login(t, users, &rehashingHasher{passwordHasher{valid: true}})
	if len(users.calls) != 1 || users.calls[0] != "rehash" {
		t.Fatalf("rehash calls %v; want one, before the session is stamped", users.calls)
	}
	if users.current != "stored-hash" || users.replacement != "upgraded-hash" || user.PasswordHash != "upgraded-hash" {
		t.Fatalf("swapped %q→%q, user now %q", users.current, users.replacement, user.PasswordHash)
	}
	if session.loginCalls != 1 {
		t.Fatal("sign-in not completed")
	}
}

func TestLoginKeepsACurrentHash(t *testing.T) {
	users := &rehashingUsers{userRepository: newUserRepository(existingUser()), session: &sessionPort{}}
	login(t, users, &passwordHasher{valid: true})
	if len(users.calls) != 0 {
		t.Fatalf("current hash rehashed: %v", users.calls)
	}
}

func TestLoginSucceedsWhenTheRehashWriteFails(t *testing.T) {
	session := &sessionPort{}
	users := &rehashingUsers{userRepository: newUserRepository(existingUser()), session: session, err: errors.New("concurrent password change")}
	user := login(t, users, &rehashingHasher{passwordHasher{valid: true}})
	if user.PasswordHash != "stored-hash" || session.loginCalls != 1 {
		t.Fatalf("failed upgrade must keep the old hash and still sign in (hash %q, logins %d)", user.PasswordHash, session.loginCalls)
	}
}

func TestLoginNeverRehashesAfterAWrongPassword(t *testing.T) {
	users := &rehashingUsers{userRepository: newUserRepository(existingUser()), session: &sessionPort{}}
	_, err := usecases.NewLogin(users, &rehashingHasher{passwordHasher{valid: false}}, users.session).Execute(context.Background(), usecases.LoginInput{Email: "ada@example.test", Password: "wrong"})
	if !errors.Is(err, usecases.ErrInvalidCredentials) || len(users.calls) != 0 {
		t.Fatalf("wrong password: err %v, rehash calls %v", err, users.calls)
	}
}
