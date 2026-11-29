package documents

import (
	"reflect"
	"testing"

	"github.com/gorazana/defender/domain"
)

func TestAccountSchemasUseFamiliarLabelsWithoutChangingIdentifiers(t *testing.T) {
	accounts := NewAccounts()
	read := accounts.Schema()
	importing := accounts.Target().Schema()
	exporting := accounts.Export().Schema()
	if read.SourceID != "access.tenant_accounts" || read.DataSchema.ID != "access.tenant_accounts.record" || read.DataSchema.Version != 1 ||
		importing.ID != "access.tenant_accounts" || importing.Version != 1 || exporting.ID != "access.tenant_accounts" || exporting.Version != 1 {
		t.Fatal("account schema identifiers or versions changed")
	}
	for _, got := range []map[string]string{read.DataSchema.Labels, exporting.Labels} {
		if !reflect.DeepEqual(got, labels("Accounts", "Comptes")) {
			t.Errorf("account chooser labels = %#v", got)
		}
	}
	if !reflect.DeepEqual(importing.Labels, labels("Accounts (list of people)", "Comptes (liste de personnes)")) {
		t.Errorf("account import labels = %#v", importing.Labels)
	}
	if importing.Fields[0].Key != "email" || importing.Fields[0].Example != "j.smith@portal.example" {
		t.Errorf("email example = %#v", importing.Fields[0])
	}
}

func TestAccountDataKeepsStoredRoleValuesForImportRoundTrips(t *testing.T) {
	user := domain.User{Roles: []domain.Role{
		{Name: "owner", DisplayName: "Tenant owner"},
		{Name: "custom", DisplayName: "  Custom tenant role  "},
		{Name: "bare", DisplayName: ""},
	}}
	got := accountValues(user, []string{"role", "roles"})
	want := map[string]string{"role": "Tenant owner", "roles": "Tenant owner,   Custom tenant role  , bare"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored role export values changed: %#v; want %#v", got, want)
	}
}
