package documents

import (
	"context"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/readsource"
	"github.com/gorazana/defender/contracts"
)

type deniedArtifactChecker struct{}

func (deniedArtifactChecker) Allows(context.Context, uint, string) (bool, error) { return false, nil }
func TestArtifactRejectsRevokedSourceAuthority(t *testing.T) {
	s := &Accounts{Checker: func() (contracts.AccountPermissions, error) { return deniedArtifactChecker{}, nil }}
	ctx := scope.WithTenant(context.Background(), 1)
	who := corecontracts.ReadActor{UserID: 2}
	identity, err := readsource.NewArtifactIdentity(ctx, who, s.Schema(), []string{"1"}, []string{"full_name"})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := readsource.SealArtifact(s.Schema(), 1, artifactProof{Identity: identity})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeArtifact(ctx, who, receipt); err == nil {
		t.Fatal("revoked provider authority accepted")
	}
	if _, _, err := s.ResolveArtifact(ctx, who, []string{"1"}, []string{"full_name"}); err == nil {
		t.Fatal("unauthorized capture accepted")
	}
}
