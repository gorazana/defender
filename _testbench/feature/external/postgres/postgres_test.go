package postgres_test

import (
	"os"
	"app/tests/packages/access/feature/external/fixture"
	"testing"
)

func TestExternalIdentitiesPostgreSQL(t *testing.T) {
	dsn := os.Getenv("SSO_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SSO_TEST_POSTGRES_DSN not set: requires a disposable PostgreSQL database")
	}
	fixture.Run(t, dsn)
}
