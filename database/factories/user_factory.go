package factories

import "github.com/brianvoe/gofakeit/v7"

// UserFactory generates unprivileged test users. Never call it from production seeders.
type UserFactory struct{}

// Definition defines test defaults. The bcrypt hash is for the test-only password "password".
// Override Password with a Goravel Hash.Make result when testing authentication.
func (*UserFactory) Definition() map[string]any {
	return map[string]any{
		"Name":     gofakeit.Name(),
		"Email":    gofakeit.UUID() + "@example.test",
		"Password": "$2a$10$tLRpnWXPr3SvbrnQqY6lauhDg8MP2iWUYrQy.xCcLah2K.C/UZVr2",
	}
}
