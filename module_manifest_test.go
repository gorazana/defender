package defender_test

import (
	"os"
	"reflect"
	"testing"

	"github.com/gorazana/core/module/manifest"
)

func TestManifestUsesFinalSchemaAndPreservesOwnedStores(t *testing.T) {
	file, err := os.Open("module.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	metadata, err := manifest.Decode(file)
	if err != nil {
		t.Fatalf("strict schema-2 manifest: %v", err)
	}
	if metadata.Schema != 2 || metadata.Key != "access" || !metadata.Protected || metadata.Package != "github.com/gorazana/defender" {
		t.Fatalf("module identity = %#v", metadata)
	}
	wantInstallation := []string{"users", "roles", "permissions", "role_user", "permission_role", "permission_user", "account_tokens", "account_sessions", "access_external_identities", "account_avatars"}
	wantScoped := []string{"member_users", "member_roles", "member_permissions", "member_role_user", "member_permission_role", "member_permission_user", "member_account_tokens", "member_account_sessions", "member_external_identities", "member_sso_policy", "member_account_avatars", "access_person_accounts"}
	if !reflect.DeepEqual(metadata.Storage.Installation, wantInstallation) || !reflect.DeepEqual(metadata.Storage.Scoped, wantScoped) {
		t.Fatalf("owned store tables changed: %#v", metadata.Storage)
	}
	for _, capability := range metadata.Provides {
		if capability.Version != (manifest.APIVersion{Major: 1}) {
			t.Fatalf("capability version = %#v", capability)
		}
	}
}

func TestManifestDeclaresOptionalIntegrationsAndSharedPermissionUse(t *testing.T) {
	file, err := os.Open("module.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	metadata, err := manifest.Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	for capability, optional := range map[string]bool{
		"privacy.registry":            true,
		"data.registry":               true,
		"read_sources.registry":       true,
		"security.permission_checker": false,
		"access.password_hasher":      false,
	} {
		t.Run(capability, func(t *testing.T) {
			for _, required := range metadata.Requires {
				if required.Capability == capability {
					if required.Range != "^1" || required.Optional != optional {
						t.Fatalf("integration requirement = %+v; optional = %t", required, optional)
					}
					return
				}
			}
			t.Fatalf("missing integration requirement %s", capability)
		})
	}
}
