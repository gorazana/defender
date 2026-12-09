package defender_test

import (
	"slices"
	"testing"

	"github.com/goravel/framework/contracts/binding"

	coresecurity "github.com/gorazana/core/contracts/security"
	defender "github.com/gorazana/defender"
)

// ADR-21 case 2 applied to Defender (ADR-23 R49): each security port is
// bound by its own provider that binds nothing else, so selecting another
// module's implementation of one port omits exactly that provider and no
// other Defender binding is lost.
func TestEachSecurityPortHasItsOwnProvider(t *testing.T) {
	descriptor := defender.Module()
	provided := map[string]bool{}
	for _, capability := range descriptor.Manifest().Provides {
		provided[capability.Capability] = true
	}
	for _, port := range []string{coresecurity.IdentityBinding, coresecurity.PermissionsBinding, coresecurity.CatalogueBinding, coresecurity.AccountsBinding} {
		if !provided[port] {
			t.Errorf("module.json does not provide %s", port)
		}
		owners := 0
		for _, provider := range descriptor.Providers() {
			related, ok := provider.(interface{ Relationship() binding.Relationship })
			if !ok || !slices.Contains(related.Relationship().Bindings, port) {
				continue
			}
			owners++
			if bindings := related.Relationship().Bindings; len(bindings) != 1 {
				t.Errorf("%T binds %v besides %s", provider, bindings, port)
			}
		}
		if owners != 1 {
			t.Errorf("%s is bound by %d providers, want 1", port, owners)
		}
	}
	for _, legacy := range []string{"security.current_identity", "security.permission_checker", "security.tenant_accounts", "security.tenant_permissions", "security.landlord_accounts", "access.landlord_accounts", "access.tenant_accounts", "access.member_permissions"} {
		if provided[legacy] {
			t.Errorf("legacy capability %s is still provided", legacy)
		}
		for _, provider := range descriptor.Providers() {
			if related, ok := provider.(interface{ Relationship() binding.Relationship }); ok && slices.Contains(related.Relationship().Bindings, legacy) {
				t.Errorf("%T still binds %s", provider, legacy)
			}
		}
	}
}
