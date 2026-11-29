package usecases_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

func TestRegisterRejectsExistingNormalizedEmail(t *testing.T) {
	repository := newUserRepository(existingUser())
	user, err := usecases.NewRegister(repository, &passwordHasher{}).Execute(context.Background(), usecases.RegisterInput{Email: " ADA@Example.Test "})
	if user != nil || !errors.Is(err, usecases.ErrEmailAlreadyRegistered) {
		t.Fatalf("got user %v, error %v; want duplicate email", user, err)
	}
	if len(repository.users) != 1 {
		t.Fatal("duplicate registration changed the stored users")
	}
}

func TestRegisterPropagatesLookupErrors(t *testing.T) {
	failure := errors.New("email lookup unavailable")
	t.Run("register", func(t *testing.T) {
		repository := newUserRepository()
		repository.lookupError = failure
		user, err := usecases.NewRegister(repository, &passwordHasher{}).Execute(context.Background(), usecases.RegisterInput{Email: "ada@example.test"})
		if user != nil || !errors.Is(err, failure) {
			t.Fatalf("got user %v, error %v; want %v", user, err, failure)
		}
		if len(repository.users) != 0 {
			t.Fatal("failed registration persisted a user")
		}
	})

}

func TestLoginMapsMissingUserToInvalidCredentials(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrapped=%t", wrapped), func(t *testing.T) {
			repository := newUserRepository()
			if wrapped {
				repository.lookupError = fmt.Errorf("email lookup: %w", contracts.ErrUserNotFound)
			}
			session := &sessionPort{}
			user, err := usecases.NewLogin(repository, &passwordHasher{}, session).Execute(context.Background(), usecases.LoginInput{Email: "ada@example.test"})
			if user != nil || !errors.Is(err, usecases.ErrInvalidCredentials) {
				t.Fatalf("got user %v, error %v; want invalid credentials", user, err)
			}
			if session.loginCalls != 0 {
				t.Fatal("missing account created a session")
			}
		})
	}
}

func TestLoginNormalizesEmailBeforeLookup(t *testing.T) {
	repository := newUserRepository(existingUser())
	repository.lookupError = errors.New("lookup unavailable")
	session := &sessionPort{}
	_, err := usecases.NewLogin(repository, &passwordHasher{}, session).Execute(context.Background(), usecases.LoginInput{Email: " ADA@Example.Test "})
	if !errors.Is(err, repository.lookupError) {
		t.Fatalf("got %v; want lookup error", err)
	}
	if repository.lastEmail != "ada@example.test" {
		t.Fatalf("lookup used %q; want normalized email", repository.lastEmail)
	}
	if session.loginCalls != 0 {
		t.Fatal("failed account lookup created a session")
	}
}

func TestLoginCreatesSessionForVerifiedUser(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	storedUser := existingUser()
	passwords := &passwordHasher{valid: true}
	session := &sessionPort{}
	user, err := usecases.NewLogin(newUserRepository(storedUser), passwords, session).Execute(ctx, usecases.LoginInput{
		Email: " ADA@Example.Test ", Password: "correct-password",
	})
	if err != nil || user != storedUser {
		t.Fatalf("got user %v, error %v; want stored user", user, err)
	}
	if passwords.checkedPassword != "correct-password" || passwords.checkedHash != storedUser.PasswordHash {
		t.Fatal("login did not verify the submitted password against the stored hash")
	}
	if session.loginCalls != 1 || session.loginID != storedUser.ID || session.ctx != ctx {
		t.Fatalf("session received calls=%d, id=%d, context=%v", session.loginCalls, session.loginID, session.ctx)
	}
}

func TestLoginRejectsWrongPasswordWithoutSession(t *testing.T) {
	passwords := &passwordHasher{}
	session := &sessionPort{}
	user, err := usecases.NewLogin(newUserRepository(existingUser()), passwords, session).Execute(context.Background(), usecases.LoginInput{
		Email: "ada@example.test", Password: "incorrect",
	})
	if user != nil || !errors.Is(err, usecases.ErrInvalidCredentials) {
		t.Fatalf("got user %v, error %v; want invalid credentials", user, err)
	}
	if !passwords.checked || session.loginCalls != 0 {
		t.Fatal("incorrect password either skipped verification or created a session")
	}
}

func TestLoginPropagatesSessionError(t *testing.T) {
	failure := errors.New("session unavailable")
	session := &sessionPort{loginError: failure}
	user, err := usecases.NewLogin(newUserRepository(existingUser()), &passwordHasher{valid: true}, session).Execute(context.Background(), usecases.LoginInput{
		Email: "ada@example.test", Password: "correct-password",
	})
	if user != nil || !errors.Is(err, failure) || session.loginCalls != 1 {
		t.Fatalf("got user %v, error %v, calls %d; want session error", user, err, session.loginCalls)
	}
}

func TestEstablishDelegatesSessionCreation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := &sessionPort{}
	user := existingUser()
	if err := usecases.NewLogin(newUserRepository(), &passwordHasher{}, session).Establish(ctx, user); err != nil {
		t.Fatal(err)
	}
	if session.loginCalls != 1 || session.loginID != user.ID || session.ctx != ctx {
		t.Fatal("establish did not pass the user identity and context to the session port")
	}
}

func TestCurrentUserResolvesSessionIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	storedUser := existingUser()
	repository := newUserRepository(storedUser)
	session := &sessionPort{userID: storedUser.ID}
	user, err := usecases.NewCurrentUser(repository, session).Execute(ctx)
	if err != nil || user != storedUser {
		t.Fatalf("got user %v, error %v; want stored user", user, err)
	}
	if repository.lastID != storedUser.ID || session.ctx != ctx {
		t.Fatal("current user did not use the session identity and request context")
	}
}

func TestCurrentUserRejectsAbsentIdentityBeforeRepositoryLookup(t *testing.T) {
	for _, identityError := range []error{nil, contracts.ErrUserNotFound} {
		t.Run(fmt.Sprintf("error=%v", identityError), func(t *testing.T) {
			repository := newUserRepository(existingUser())
			session := &sessionPort{userIDError: identityError}
			user, err := usecases.NewCurrentUser(repository, session).Execute(context.Background())
			if user != nil || !errors.Is(err, contracts.ErrUserNotFound) {
				t.Fatalf("got user %v, error %v; want missing user", user, err)
			}
			if repository.findIDCalls != 0 {
				t.Fatal("missing identity reached the repository")
			}
		})
	}
}

func TestCurrentUserPropagatesErrors(t *testing.T) {
	failure := errors.New("identity lookup unavailable")
	for _, test := range []struct {
		name            string
		sessionError    error
		repositoryError error
		want            error
	}{
		{name: "session", sessionError: failure, want: failure},
		{name: "repository", repositoryError: failure, want: failure},
		{name: "missing user", repositoryError: fmt.Errorf("user lookup: %w", contracts.ErrUserNotFound), want: contracts.ErrUserNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := newUserRepository(existingUser())
			repository.lookupError = test.repositoryError
			session := &sessionPort{userID: 7, userIDError: test.sessionError}
			user, err := usecases.NewCurrentUser(repository, session).Execute(context.Background())
			if user != nil || !errors.Is(err, test.want) {
				t.Fatalf("got user %v, error %v; want %v", user, err, test.want)
			}
			if test.sessionError != nil && repository.findIDCalls != 0 {
				t.Fatal("failed session identity reached the repository")
			}
		})
	}
}

func TestLogoutDelegatesToSession(t *testing.T) {
	for _, failure := range []error{nil, errors.New("logout failed")} {
		t.Run(fmt.Sprintf("error=%v", failure), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			session := &sessionPort{logoutError: failure}
			err := usecases.NewLogout(session).Execute(ctx)
			if !errors.Is(err, failure) || session.logoutCalls != 1 || session.ctx != ctx {
				t.Fatalf("logout returned %v with calls=%d, context=%v", err, session.logoutCalls, session.ctx)
			}
		})
	}
}

type userRepository struct {
	users       map[uint]*domain.User
	lookupError error
	lastEmail   string
	lastID      uint
	findIDCalls int
}

var _ contracts.UserRepository = (*userRepository)(nil)

func newUserRepository(users ...*domain.User) *userRepository {
	repository := &userRepository{users: make(map[uint]*domain.User)}
	for _, user := range users {
		repository.users[user.ID] = user
	}
	return repository
}

func (r *userRepository) EmailExists(_ context.Context, email string) (bool, error) {
	user, err := r.FindByEmail(context.Background(), email)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return false, nil
	}
	return user != nil, err
}

func (r *userRepository) FindByEmail(_ context.Context, email string) (*domain.User, error) {
	r.lastEmail = email
	if r.lookupError != nil {
		return nil, r.lookupError
	}
	for _, user := range r.users {
		if user.Email == email {
			return user, nil
		}
	}
	return nil, contracts.ErrUserNotFound
}

func (r *userRepository) FindByID(_ context.Context, id uint) (*domain.User, error) {
	r.lastID = id
	r.findIDCalls++
	if r.lookupError != nil {
		return nil, r.lookupError
	}
	if user, exists := r.users[id]; exists {
		return user, nil
	}
	return nil, contracts.ErrUserNotFound
}

func (r *userRepository) Create(_ context.Context, user *domain.User) error {
	user.ID = uint(len(r.users) + 1)
	r.users[user.ID] = user
	return nil
}

func existingUser() *domain.User {
	return &domain.User{Base: coredomain.Base{ID: 7}, Name: "Ada", Email: "ada@example.test", PasswordHash: "stored-hash"}
}

type passwordHasher struct {
	checked         bool
	valid           bool
	checkedPassword string
	checkedHash     string
}

func (*passwordHasher) Make(string) (string, error) { return "hash", nil }
func (*passwordHasher) NeedsRehash(string) bool     { return false }
func (p *passwordHasher) Check(password, hashed string) bool {
	p.checked = true
	p.checkedPassword = password
	p.checkedHash = hashed
	return p.valid
}
func TestMissingAccountStillChecksPassword(t *testing.T) {
	p := &passwordHasher{}
	_, err := usecases.NewLogin(newUserRepository(), p, &sessionPort{}).Execute(context.Background(), usecases.LoginInput{Email: "missing@example.test", Password: "incorrect"})
	if !errors.Is(err, usecases.ErrInvalidCredentials) || !p.checked {
		t.Fatal("missing account skipped password work")
	}
	if p.checkedPassword != "incorrect" || p.checkedHash != "" {
		t.Fatal("missing account did not request dummy password verification")
	}
}

type sessionPort struct {
	ctx         context.Context
	loginID     uint
	loginCalls  int
	logoutCalls int
	userID      uint
	loginError  error
	logoutError error
	userIDError error
}

var _ contracts.Session = (*sessionPort)(nil)

func (s *sessionPort) Login(ctx context.Context, id uint) error {
	s.ctx = ctx
	s.loginID = id
	s.loginCalls++
	return s.loginError
}

func (s *sessionPort) Logout(ctx context.Context) error {
	s.ctx = ctx
	s.logoutCalls++
	return s.logoutError
}

func (s *sessionPort) UserID(ctx context.Context) (uint, error) {
	s.ctx = ctx
	return s.userID, s.userIDError
}

// countingHasher records each password hash made.
type countingHasher struct{ makes int }

func (h *countingHasher) Make(string) (string, error) { h.makes++; return "hash", nil }
func (*countingHasher) Check(string, string) bool     { return false }
func (*countingHasher) NeedsRehash(string) bool       { return false }

// SEC-015: registering an address that already has an account does the same
// password work as registering a new one.
func TestRegisterHashesForNewAndExistingAddresses(t *testing.T) {
	for _, email := range []string{"new@example.test", " ADA@Example.Test "} {
		hasher := &countingHasher{}
		_, err := usecases.NewRegister(newUserRepository(existingUser()), hasher).Execute(context.Background(), usecases.RegisterInput{Name: "Synthetic", Email: email, Password: "Synthetic-register-fixture-1!"})
		if err != nil && !errors.Is(err, usecases.ErrEmailAlreadyRegistered) {
			t.Fatal(err)
		}
		if hasher.makes != 1 {
			t.Fatalf("%q: %d password hashes, want 1", email, hasher.makes)
		}
	}
}
