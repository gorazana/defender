package domain

import (
	"encoding/json"
	"strings"
	"testing"

	coredomain "github.com/gorazana/core/domain"
)

func TestUserJSONIncludesPublicFieldsAndExcludesPasswordHash(t *testing.T) {
	user := User{
		Base:         coredomain.Base{ID: 7},
		Name:         "Ada",
		Email:        "ada@example.test",
		PasswordHash: "password-hash",
	}

	encoded, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	result := string(encoded)
	if strings.Contains(result, "password") {
		t.Fatalf("user JSON exposed password information: %s", result)
	}
	for _, field := range []string{`"id":7`, `"name":"Ada"`, `"email":"ada@example.test"`} {
		if !strings.Contains(result, field) {
			t.Errorf("user JSON is missing %s: %s", field, result)
		}
	}
}
