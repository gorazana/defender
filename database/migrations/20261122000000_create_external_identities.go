package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"
	"github.com/gorazana/core/facades"
)

type CreateExternalIdentities struct{}

func (*CreateExternalIdentities) Signature() string {
	return "20261122000000_create_external_identities"
}
func (*CreateExternalIdentities) Up() error {
	s := facades.Schema()
	if s.HasTable("access_external_identities") {
		return nil
	}
	return s.Create("access_external_identities", func(t schema.Blueprint) {
		t.String("provider_id", 64)
		t.String("subject", 255)
		t.String("provider_label", 200)
		t.Primary("provider_id", "subject")
		t.UnsignedBigInteger("user_id")
		t.String("created_at", 40)
		t.Foreign("user_id").References("id").On("users").CascadeOnDelete()
	})
}
func (*CreateExternalIdentities) Down() error {
	return facades.Schema().DropIfExists("access_external_identities")
}
