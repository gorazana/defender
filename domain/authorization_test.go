package domain

import "testing"

func TestEffectivePermissionsForDisplayAreSortedAndDeduplicated(t *testing.T) {
	u := &User{Roles: []Role{{Permissions: []Permission{{Name: "access.users.view"}}}}, Permissions: []Permission{{Name: "access.users.create"}, {Name: "access.users.view"}}}
	if got := u.EffectivePermissions(); len(got) != 2 || got[0].Name != "access.users.create" || got[1].Name != "access.users.view" {
		t.Fatalf("effective grants: %#v", got)
	}
	var nobody *User
	if nobody.EffectivePermissions() != nil {
		t.Fatal("nil user has display grants")
	}
}
