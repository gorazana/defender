package usecases

import (
	"context"
	"errors"
	"strings"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/domain"
)

type invitedOwnerStore struct {
	owner   *domain.User
	created bool
}

func (s *invitedOwnerStore) Owner(context.Context) (*domain.User, error) {
	if s.owner == nil {
		return nil, corecontracts.ErrTenantOwnerMissing
	}
	return s.owner, nil
}
func (s *invitedOwnerStore) CreateInvited(_ context.Context, in OwnerInvitationInput) (*domain.User, error) {
	s.created = true
	s.owner = &domain.User{Name: in.Name, Email: in.Email, Status: domain.StatusInvited}
	s.owner.ID = 7
	return s.owner, nil
}

type ownerLinks struct {
	sent    bool
	address string
	err     error
}

func (s *ownerLinks) Invite(_ context.Context, _ *domain.User, compose Compose) error {
	s.sent = true
	_, s.address = compose("synthetic-link-token")
	return s.err
}

func TestOwnerInvitationRequiresRealMailBeforeCreatingAnAccount(t *testing.T) {
	owners, links := &invitedOwnerStore{}, &ownerLinks{}
	op := OwnerInvitations{Owners: owners, Invitations: links, Ready: func(context.Context) bool { return false }}
	if _, err := op.Execute(context.Background(), OwnerInvitationInput{Name: "Ada", Email: "ada@example.test"}); !errors.Is(err, corecontracts.ErrMailDeliveryUnavailable) {
		t.Fatalf("unconfigured invitation: %v", err)
	}
	if owners.created || links.sent {
		t.Fatal("unconfigured delivery created or invited an owner")
	}
}

func TestOwnerInvitationCreatesAndResendsUsingTheTenantAddress(t *testing.T) {
	owners, links := &invitedOwnerStore{}, &ownerLinks{}
	op := OwnerInvitations{Owners: owners, Invitations: links, Ready: func(context.Context) bool { return true },
		URL: func(context.Context, string) (string, error) { return "https://north.example.test/invitation/", nil },
		Compose: func(base string) Compose {
			return func(token string) (string, string) { return "Invitation", base + token }
		},
	}
	id, err := op.Execute(context.Background(), OwnerInvitationInput{Name: "Ada", Email: "ada@example.test"})
	if err != nil || id != 7 || !owners.created || !links.sent || owners.owner.Status != domain.StatusInvited || !strings.HasPrefix(links.address, "https://north.example.test/invitation/") {
		t.Fatalf("invitation: %d, %v, %#v, %#v", id, err, owners, links)
	}
	owners.created, links.sent = false, false
	if _, err = op.Execute(context.Background(), OwnerInvitationInput{}); err != nil || owners.created || !links.sent {
		t.Fatalf("resend replaced owner: %v", err)
	}
	links.err = ErrTooManyRequests
	if _, err = op.Execute(context.Background(), OwnerInvitationInput{}); !errors.Is(err, corecontracts.ErrTenantOwnerInvitationLimited) {
		t.Fatalf("invitation quota was not preserved: %v", err)
	}
	links.err = nil
	owners.owner.Status = domain.StatusActive
	links.sent = false
	if _, err = op.Execute(context.Background(), OwnerInvitationInput{}); !errors.Is(err, corecontracts.ErrTenantOwnerExists) || links.sent {
		t.Fatalf("active owner invited: %v", err)
	}
}

func TestOwnerInvitationDoesNotCreateWithoutATenantDestination(t *testing.T) {
	owners, links := &invitedOwnerStore{}, &ownerLinks{}
	op := OwnerInvitations{Owners: owners, Invitations: links, Ready: func(context.Context) bool { return true }, URL: func(context.Context, string) (string, error) { return "", corecontracts.ErrTenantUnavailable }}
	if _, err := op.Execute(context.Background(), OwnerInvitationInput{Name: "Ada", Email: "ada@example.test"}); !errors.Is(err, corecontracts.ErrTenantUnavailable) || owners.created || links.sent {
		t.Fatalf("missing destination: %v", err)
	}
}
