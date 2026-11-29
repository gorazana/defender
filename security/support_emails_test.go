package security

import (
	"context"
	"errors"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
)

// emailOnlyActors answers FindByEmail one address at a time.
type emailOnlyActors struct {
	countingActors
	asked []string
}

func (e *emailOnlyActors) FindByEmail(_ context.Context, email string) (*corecontracts.WorkspaceActor, error) {
	e.asked = append(e.asked, email)
	if email == "known@example.test" {
		return &corecontracts.WorkspaceActor{ID: 7, Name: "Known", Email: email}, nil
	}
	return nil, nil
}

// emailBatchActors also answers FindEachByEmail.
type emailBatchActors struct {
	emailOnlyActors
	batches int
	err     error
}

func (e *emailBatchActors) FindEachByEmail(_ context.Context, emails []string) (map[string]corecontracts.WorkspaceActorName, error) {
	e.batches++
	if e.err != nil {
		return nil, e.err
	}
	out := map[string]corecontracts.WorkspaceActorName{}
	for _, email := range emails {
		if email == "known@example.test" {
			out[email] = corecontracts.WorkspaceActorName{ID: 7, Name: "Known", Email: email}
		}
	}
	return out, nil
}

func TestSupportActorsFindEachByEmail(t *testing.T) {
	ctx := context.Background()
	batch := &emailBatchActors{}
	got, err := SupportActors{Inner: batch}.FindEachByEmail(ctx, []string{"known@example.test", "other@example.test"})
	if err != nil || batch.batches != 1 || len(batch.asked) != 0 || len(got) != 1 || got["known@example.test"].ID != 7 {
		t.Fatalf("batch: got %v err %v batches %d asked %v", got, err, batch.batches, batch.asked)
	}
	// The inner batch error is returned without a retry.
	down := errors.New("down")
	batch = &emailBatchActors{err: down}
	got, err = SupportActors{Inner: batch}.FindEachByEmail(ctx, []string{"known@example.test", "other@example.test"})
	if !errors.Is(err, down) || got == nil || len(got) != 0 || batch.batches != 1 || len(batch.asked) != 0 {
		t.Fatalf("batch error: got %v err %v batches %d asked %v", got, err, batch.batches, batch.asked)
	}
	// An inner without the batch is asked per address.
	single := &emailOnlyActors{}
	got, err = SupportActors{Inner: single}.FindEachByEmail(ctx, []string{"Known@example.test", "other@example.test", "known@example.test"})
	if err != nil || len(single.asked) != 2 || len(got) != 1 || got["known@example.test"].Name != "Known" {
		t.Fatalf("fallback: got %v err %v asked %v", got, err, single.asked)
	}
}
