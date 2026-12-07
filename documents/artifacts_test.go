package documents

import (
	"context"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/readsource"
)

func TestArtifactRejectsRevokedSourceAuthority(t *testing.T) {
	s := &Accounts{Allows: func(context.Context, string) (bool, error) { return false, nil }}
	ctx := scope.WithActor(scope.WithTenant(context.Background(), 1), scope.Actor{Kind: scope.User, ID: 2})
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
