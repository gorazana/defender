package usecases_test

import (
	"context"
	"errors"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/usecases"
)

// peopleFake sees only the people in visible.
type peopleFake struct {
	corecontracts.PeopleDirectory
	visible map[string]bool
}

func (p peopleFake) Resolve(_ context.Context, _ uint, ids []string) ([]corecontracts.DirectoryPerson, error) {
	out := []corecontracts.DirectoryPerson{}
	for _, id := range ids {
		if p.visible[id] {
			out = append(out, corecontracts.DirectoryPerson{ID: id})
		}
	}
	return out, nil
}

type writesFake struct{ corecontracts.DirectoryWrites }

// Review 1 and 7: the users page never links the actor's own account, and
// links only a person the actor may see.
func TestAccountPeopleLinkRules(t *testing.T) {
	_, manage, _ := fixture()
	l := &links{byPerson: map[string]uint{"p1": 0, "hidden": 0}}
	people := usecases.AccountPeople{Users: manage, Links: l, Writes: writesFake{}, People: peopleFake{visible: map[string]bool{"p1": true}}}
	ctx := tenantCtx()
	if _, err := people.Link(ctx, 1, 1, "p1"); !errors.Is(err, usecases.ErrOwnAccountLink) {
		t.Fatalf("own account: %v", err)
	}
	if _, _, err := people.Create(ctx, 1, 1); !errors.Is(err, usecases.ErrOwnAccountLink) {
		t.Fatalf("own account record: %v", err)
	}
	if _, err := people.Link(ctx, 1, 3, "hidden"); !errors.Is(err, usecases.ErrPersonNotVisible) {
		t.Fatalf("hidden person: %v", err)
	}
	if _, err := people.Link(ctx, 1, 2, "p1"); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("account outside the authority: %v", err)
	}
	if _, err := people.Link(ctx, 1, 3, "p1"); err != nil || l.byPerson["p1"] != 3 {
		t.Fatalf("link: %v %v", err, l.byPerson)
	}
}

type pagedPeopleFake struct {
	corecontracts.PeopleDirectory
	viewer uint
	page   int
}

func (p *pagedPeopleFake) SearchDetailedPage(_ context.Context, viewer uint, query string, page, limit int) ([]corecontracts.DirectoryPersonMatch, bool, error) {
	p.viewer, p.page = viewer, page
	if page == 1 {
		return []corecontracts.DirectoryPersonMatch{{DirectoryPerson: corecontracts.DirectoryPerson{ID: "linked", AccountID: 42}}}, true, nil
	}
	return []corecontracts.DirectoryPersonMatch{{DirectoryPerson: corecontracts.DirectoryPerson{ID: "eligible", Name: "Eligible"}, Summary: "Reference 17"}}, false, nil
}

func TestAccountPeoplePickerContinuesAcrossIneligiblePage(t *testing.T) {
	source := &pagedPeopleFake{}
	a := usecases.AccountPeople{People: source}
	rows, more, err := a.SearchPage(tenantCtx(), 9, "", 1)
	if err != nil || len(rows) != 0 || !more || source.viewer != 9 || source.page != 1 {
		t.Fatalf("first page: %v %v %v", rows, more, err)
	}
	rows, more, err = a.SearchPage(tenantCtx(), 9, "", 2)
	if err != nil || len(rows) != 1 || rows[0].ID != "eligible" || more || source.page != 2 {
		t.Fatalf("second page: %v %v %v", rows, more, err)
	}
}
