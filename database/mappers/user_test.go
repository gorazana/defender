package mappers

import (
	"reflect"
	"testing"
	"time"

	"github.com/gorazana/core/domain"
	"github.com/gorazana/defender/database/entities"
	authdomain "github.com/gorazana/defender/domain"
)

func TestUserMappingRoundTrip(t *testing.T) {
	createdAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	user := &authdomain.User{
		Base: domain.Base{
			ID:        7,
			CreatedAt: createdAt,
			CreatedBy: uintPointer(3),
			UpdatedAt: createdAt,
			UpdatedBy: uintPointer(4),
		},
		Name:         "Ada",
		Email:        "ada@example.test",
		PasswordHash: "hashed-password",
		Status:       authdomain.StatusInactive,
		LastSignInAt: &createdAt,
	}

	entity := UserToEntity(user)
	if entity.ID != user.ID || entity.Password != user.PasswordHash || *entity.CreatedBy != 3 || *entity.UpdatedBy != 4 {
		t.Fatalf("domain-to-entity mapping lost fields: %#v", entity)
	}

	got := UserToDomain(entity)
	if !reflect.DeepEqual(got, user) {
		t.Fatalf("entity-to-domain mapping = %#v, want %#v", got, user)
	}
}

func TestUsersWithoutStatusMapAsActive(t *testing.T) {
	if got := UserToDomain(&entities.User{ID: 1}); got.Status != authdomain.StatusActive || !got.Active() {
		t.Fatalf("status-less record mapped to %q", got.Status)
	}
	if got := UserToEntity(&authdomain.User{}); got.Status != authdomain.StatusActive {
		t.Fatalf("new account stored with status %q", got.Status)
	}
}

func TestUserToDomainHandlesNilEntity(t *testing.T) {
	var user *entities.User
	if got := UserToDomain(user); got != nil {
		t.Fatalf("mapping nil entity = %#v, want nil", got)
	}

}

func uintPointer(value uint) *uint {
	return &value
}
