package mappers

import (
	"bytes"
	"encoding/json"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
	"testing"
)

func TestAvatarMappingsKeepContentPrivateAndProjectVersions(t *testing.T) {
	avatar := domain.Avatar{Version: "version", MediaType: "image/png", Data: []byte{1, 2, 3}}
	central := AvatarToEntity(0, 7, avatar).(*entities.AccountAvatar)
	tenant := AvatarToEntity(9, 7, avatar).(*entities.MemberAccountAvatar)
	if tenant.TenantID != 9 || tenant.UserID != 7 || central.UserID != 7 {
		t.Fatal("avatar ownership was lost")
	}
	decoded, err := AvatarToDomain(tenant.AccountAvatarColumns)
	if err != nil || !bytes.Equal(decoded.Data, avatar.Data) || decoded.Version != avatar.Version {
		t.Fatal("avatar content round trip failed", err)
	}
	landlordUser := UserToDomain(&entities.User{AvatarVersion: "version"})
	tenantUser := MemberUserToDomain(entities.MemberUser{AvatarVersion: "version"})
	for _, user := range []*domain.User{landlordUser, &tenantUser} {
		if user.AvatarVersion != "version" {
			t.Fatal("version missing from account projection")
		}
		encoded, err := json.Marshal(user)
		if err != nil || bytes.Contains(encoded, []byte("version")) {
			t.Fatal("private version reached public user JSON", err)
		}
	}
}
