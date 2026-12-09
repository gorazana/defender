package usecases

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/gorazana/defender/contracts"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/domain"
)

// ErrPersonAlreadyLinked: the account already has a person record.
var ErrPersonAlreadyLinked = errors.New("the account already has a person record")

// ErrOwnAccountLink: an account is never linked to a person by its own
// holder; another administrator links it.
var ErrOwnAccountLink = errors.New("you cannot link your own account")

// ErrPersonNotVisible: the person is not one the actor may see.
var ErrPersonNotVisible = errors.New("the person is not visible to you")

// ErrPeopleUnavailable: no module keeps people (Directory is not installed).
var ErrPeopleUnavailable = errors.New("person records are not available")

// AccountPeople links tenant accounts to person records kept by another
// module (Directory), only through core ports: AccountPersonLinks to link,
// DirectoryWrites to create a record, PeopleDirectory to search. Callers
// authorize the operation (access.users.update and the people module's own
// permissions); the account must be within the actor's authority.
type AccountPeople struct {
	Users  *ManageUsers
	Links  contracts.AccountPersonLinks
	Writes corecontracts.DirectoryWrites
	People corecontracts.PeopleDirectory
}

// PersonCandidate is a person without an account, for the picker.
type PersonCandidate struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Summary string `json:"summary,omitempty"`
}

// PersonOf returns the person linked to the account ("" when none).
func (a AccountPeople) PersonOf(ctx context.Context, accountID uint) (string, error) {
	if a.Links == nil {
		return "", ErrPeopleUnavailable
	}
	return a.Links.PersonOf(ctx, accountID)
}

// Search lists people without an account that viewer may see, matching
// query (name or a visible email), at most limit.
func (a AccountPeople) Search(ctx context.Context, viewer uint, query string, limit int) ([]PersonCandidate, error) {
	if a.People == nil {
		return nil, ErrPeopleUnavailable
	}
	out := []PersonCandidate{}
	if detailed, ok := a.People.(corecontracts.DirectoryPersonSearch); ok {
		matches, err := detailed.SearchDetailed(ctx, viewer, query, 50)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			if m.AccountID == 0 && len(out) < limit {
				out = append(out, PersonCandidate{ID: m.ID, Name: m.Name, Summary: m.Summary})
			}
		}
		return out, nil
	}
	people, err := a.People.Search(ctx, viewer, query, 50)
	if err != nil {
		return nil, err
	}
	for _, p := range people {
		if p.AccountID == 0 && len(out) < limit {
			out = append(out, PersonCandidate{ID: p.ID, Name: p.Name, Summary: p.Title})
		}
	}
	return out, nil
}

// SearchPage browses the same viewer-scoped register, excluding already linked
// people. Continuation tracks source pages, even when a page has no candidates.
func (a AccountPeople) SearchPage(ctx context.Context, viewer uint, query string, page int) ([]PersonCandidate, bool, error) {
	out := []PersonCandidate{}
	if a.People == nil {
		return nil, false, ErrPeopleUnavailable
	}
	if page < 1 || page > 10000 {
		return out, false, nil
	}
	if paged, ok := a.People.(corecontracts.DirectoryPersonPageSearch); ok {
		rows, more, err := paged.SearchDetailedPage(ctx, viewer, query, page, 20)
		if err != nil {
			return nil, false, err
		}
		for _, m := range rows {
			if m.AccountID == 0 {
				out = append(out, PersonCandidate{ID: m.ID, Name: m.Name, Summary: m.Summary})
			}
		}
		return out, more && page < 10000, nil
	}
	if page != 1 {
		return out, false, nil
	}
	rows, err := a.Search(ctx, viewer, query, 20)
	return rows, false, err
}

// Link links an existing person to the account. The account must be within
// the actor's authority and have no person; the person must have no account.
func (a AccountPeople) Link(ctx context.Context, actor, accountID uint, personID string) (*domain.User, error) {
	if a.Links == nil {
		return nil, ErrPeopleUnavailable
	}
	if actor == accountID {
		return nil, ErrOwnAccountLink
	}
	personID = strings.TrimSpace(personID)
	// Only a person the actor may see in the directory can be chosen.
	if a.People == nil {
		return nil, ErrPeopleUnavailable
	}
	visible, err := a.People.Resolve(ctx, actor, []string{personID})
	if err != nil {
		return nil, err
	}
	if len(visible) != 1 || visible[0].ID != personID {
		return nil, ErrPersonNotVisible
	}
	user, err := a.Users.Manageable(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if current, err := a.Links.PersonOf(ctx, user.ID); err != nil {
		return nil, err
	} else if current != "" && current != personID {
		return nil, ErrPersonAlreadyLinked
	}
	return user, a.Links.LinkAccount(ctx, contracts.AccountPersonLink{PersonID: personID, AccountID: user.ID, Actor: actor})
}

// Create writes a person record from the account (its name and email) and
// links it. The write is idempotent on the account ("access", "account:<id>"),
// so a retry after a failed link reuses the same record.
func (a AccountPeople) Create(ctx context.Context, actor, accountID uint) (*domain.User, string, error) {
	if a.Links == nil || a.Writes == nil {
		return nil, "", ErrPeopleUnavailable
	}
	if actor == accountID {
		return nil, "", ErrOwnAccountLink
	}
	user, err := a.Users.Manageable(ctx, actor, accountID)
	if err != nil {
		return nil, "", err
	}
	if current, err := a.Links.PersonOf(ctx, user.ID); err != nil {
		return nil, "", err
	} else if current != "" {
		return nil, "", ErrPersonAlreadyLinked
	}
	first, last := SplitName(user.Name)
	written, err := a.Writes.WritePerson(ctx, corecontracts.DirectoryPersonWrite{
		Ref:       corecontracts.DirectoryWriteRef{Module: "access", Ref: "account:" + strconv.FormatUint(uint64(user.ID), 10)},
		FirstName: first, LastName: last,
		Contacts: map[string]string{corecontracts.DirectoryContactEmail: user.Email},
		Actor:    actor,
	})
	if err != nil {
		return nil, "", err
	}
	if err := a.Links.LinkAccount(ctx, contracts.AccountPersonLink{PersonID: written.ID, AccountID: user.ID, Actor: actor}); err != nil {
		return nil, "", err
	}
	return user, written.ID, nil
}

// SplitName turns an account's display name into a first name and a last
// name: the last word is the last name; a single word is a first name only.
func SplitName(name string) (first, last string) {
	words := strings.Fields(name)
	switch len(words) {
	case 0:
		return "", ""
	case 1:
		return words[0], ""
	}
	return strings.Join(words[:len(words)-1], " "), words[len(words)-1]
}
