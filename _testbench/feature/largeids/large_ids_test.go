// Package largeids covers ACC-IDS-01: tenant role IDs exceed 2^53, the
// largest integer a JavaScript number holds exactly. Pages expose them as
// exact decimal strings and the forms submit those strings; the server must
// keep them exact end to end.
package largeids_test

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	accessfixture "app/tests/packages/access/feature/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/testing/accounttest"
)

const password = "Local-admin-password-734!"

func TestRoleIDsAboveTwoToThe53RoundTripExactly(t *testing.T) {
	config := facades.Config()
	directory := t.TempDir()
	for key, value := range map[string]any{"TENANT_LANDLORD_DOMAINS": "example.com",
		"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(directory, "large-ids.sqlite"),
		"session.default": "file", "session.files": filepath.Join(directory, "sessions"), "session.gc_interval": -1, "hashing.bcrypt.rounds": 4,
		"AUTH_SEED_EMAIL": "admin@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Head Administrator",
	} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	app := accessfixture.Boot(t)
	for _, command := range []string{"migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}

	// The roles live in the seeded administrator's realm (ADR-23 R63.1).
	accounts := accessfixture.AccountRealm(t, app)
	// Two distinct IDs that are not safe JavaScript integers.
	large := []uint{1080863910568919041, 4611686018427387903}
	values := make([]string, len(large))
	for i, id := range large {
		if id <= 1<<53 {
			t.Fatalf("test ID %d is a safe integer", id)
		}
		if accounts.Served {
			accounts.Exec(t, "INSERT INTO %s (id, name, display_name, description, created_at, updated_at) VALUES (?, ?, ?, '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", []string{"roles"}, id, "large-"+strconv.Itoa(i), "Large role "+strconv.Itoa(i))
		} else {
			accounts.Exec(t, "INSERT INTO %s (tenant_id, id, name, display_name, description, created_at, updated_at) VALUES (?, ?, ?, ?, '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", []string{"roles"}, accounts.Tenant, id, "large-"+strconv.Itoa(i), "Large role "+strconv.Itoa(i))
		}
		values[i] = strconv.FormatUint(uint64(id), 10)
	}

	admin := accounttest.SignIn(t, app, "localhost", "admin@example.test", password)

	// The create form offers each role by its exact decimal value.
	drawer, _ := admin.Page("/admin/users/create").Props["drawer"].(map[string]any)
	form, _ := drawer["form"].(map[string]any)
	offered := map[string]bool{}
	options, _ := form["roleOptions"].([]any)
	for _, option := range options {
		value, _ := option.(map[string]any)["value"].(string)
		offered[value] = true
	}
	for _, value := range values {
		if !offered[value] {
			t.Fatalf("role option value %s missing from %v", value, offered)
		}
	}

	// A classic form post (roles[]) and an Inertia JSON post (roles) both
	// assign exactly the two submitted roles.
	body := url.Values{"name": {"Form Person"}, "email": {"form@example.test"}, "password": {password}, "password_confirmation": {password}, "roles[]": values}
	admin.Send("POST", "/admin/users", strings.NewReader(body.Encode()), "application/x-www-form-urlencoded", "", 303)
	assertRoles(t, accounts, "form@example.test", large)

	encoded, _ := json.Marshal(map[string]any{"name": "Json Person", "email": "json@example.test", "password": password, "password_confirmation": password, "roles": values, "permissions": []string{}})
	admin.Headers["X-Inertia"] = "true"
	admin.Send("POST", "/admin/users", bytes.NewReader(encoded), "application/json", "", 303)
	delete(admin.Headers, "X-Inertia")
	assertRoles(t, accounts, "json@example.test", large)

	// Role rows carry the same exact strings for selection and bulk ids.
	found := false
	rows, _ := admin.Page("/admin/roles").Props["rows"].([]any)
	for _, row := range rows {
		r, _ := row.(map[string]any)
		if r["slug"] == "large-1" {
			found = true
			if r["key"] != values[1] {
				t.Fatalf("role row key = %v, want %s", r["key"], values[1])
			}
		}
	}
	if !found {
		t.Fatal("large role row missing from /admin/roles")
	}
}

func assertRoles(t *testing.T, accounts accessfixture.Realm, email string, want []uint) {
	t.Helper()
	user := accounts.Account(t, email)
	got := make([]uint, 0, len(user.Roles))
	for _, role := range user.Roles {
		got = append(got, role.ID)
	}
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%s roles = %v, want %v", email, got, want)
	}
}
