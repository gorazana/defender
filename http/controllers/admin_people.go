package controllers

import (
	"context"
	"errors"
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/usecases"
)

// Abilities of the people module (Directory) that the person actions of the
// users page also need. Access only names them: Gate answers false when that
// module is not installed.
const (
	peopleViewAbility   = "directory.people.view"
	peopleCreateAbility = "directory.people.create"
	peopleUpdateAbility = "directory.people.update"
)

// unlinkPerson forgets the person of a deleted account, when a module links
// people. A failure is logged: Directory treats a link to a missing account
// as no link.
func unlinkPerson(ctx context.Context, accountID, actor uint) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return
	}
	links, err := facades.Resolve[corecontracts.AccountPersonLinks](corecontracts.AccountPersonLinksBinding)
	if err != nil {
		return
	}
	if err := links.UnlinkAccount(ctx, accountID, actor); err != nil {
		facades.Log().Warning("person link of a deleted account not removed: " + err.Error())
	}
}

// accountPeople resolves the people ports; each is nil when no module
// provides it.
func (c *AdminController) accountPeople() usecases.AccountPeople {
	links, _ := facades.Resolve[corecontracts.AccountPersonLinks](corecontracts.AccountPersonLinksBinding)
	writes, _ := facades.Resolve[corecontracts.DirectoryWrites](corecontracts.DirectoryWritesBinding)
	people, _ := facades.Resolve[corecontracts.PeopleDirectory](corecontracts.PeopleDirectoryBinding)
	return usecases.AccountPeople{Users: c.users, Links: links, Writes: writes, People: people}
}

// userPerson is the drawer's person record section (nil without a module
// that keeps people, or outside a tenant).
func (c *AdminController) userPerson(ctx contractshttp.Context, user *domain.User, manageable bool, view listView) *props.UserPerson {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return nil
	}
	people := c.accountPeople()
	if people.Links == nil {
		return nil
	}
	personID, err := people.PersonOf(ctx, user.ID)
	if err != nil {
		return nil
	}
	gate := facades.Gate(ctx)
	if personID != "" {
		out := &props.UserPerson{Linked: true}
		if gate.Allows(peopleViewAbility, nil) {
			out.URL = "/directory/people/" + personID
		}
		return out
	}
	out := &props.UserPerson{}
	actorID, _ := corehttp.UserID(ctx)
	if !manageable || user.ID == actorID || !gate.Allows("access.users.update", nil) {
		return out
	}
	base := idPath(usersPath+"/", user.ID, "")
	if people.People != nil && gate.Allows(peopleUpdateAbility, nil) {
		out.SearchURL, out.LinkAction = base+"/people", base+"/person"
	}
	if people.Writes != nil && gate.Allows(peopleCreateAbility, nil) {
		out.CreateAction = base + "/person/create"
	}
	return out
}

// personActor authorizes a person action: access.users.update and the
// people module's ability.
func personActor(ctx contractshttp.Context, ability, back string) (uint, contractshttp.Response) {
	actorID, denied := actor(ctx, "access.users.update", back)
	if denied != nil {
		return 0, denied
	}
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok || !facades.Gate(ctx).Allows(ability, nil) {
		return 0, corehttp.ForbiddenResponse(ctx, corehttp.ResponseOptions{Redirect: back, Namespace: adminNamespace})
	}
	return actorID, nil
}

// SearchUserPeople lists people without an account for "Link to a person".
func (c *AdminController) SearchUserPeople(ctx contractshttp.Context) contractshttp.Response {
	actorID, denied := personActor(ctx, peopleUpdateAbility, usersPath)
	if denied != nil {
		return denied
	}
	query := strings.TrimSpace(ctx.Request().Query("q"))
	if len([]rune(query)) > 100 {
		query = string([]rune(query)[:100])
	}
	page := corehttp.PageNumber(ctx)
	found, more, err := c.accountPeople().SearchPage(ctx, actorID, query, page)
	if errors.Is(err, usecases.ErrPeopleUnavailable) {
		return corehttp.NotFoundResponse(ctx)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{})
	}
	next := 0
	if more {
		next = page + 1
	}
	return ctx.Response().Json(contractshttp.StatusOK, map[string]any{"data": found, "next_page": next})
}

// LinkUserPerson links the account to a person without an account.
func (c *AdminController) LinkUserPerson(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := personActor(ctx, peopleUpdateAbility, view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	back := view.At(idPath(usersPath+"/", id, ""))
	personID := strings.TrimSpace(ctx.Request().Input("person_id"))
	user, err := c.accountPeople().Link(ctx, actorID, id, personID)
	if err != nil {
		return personFailure(ctx, err, back, view.URL())
	}
	record(ctx, "user.person_linked", corecontracts.AuditSuccess, "user", user.ID, user.Name, []corecontracts.AuditChange{{Field: "person", After: personID}}, nil)
	return done(ctx, contractshttp.StatusOK, tr(ctx, "person_record_linked", map[string]any{"name": user.Name}), back, map[string]any{"person_id": personID})
}

// CreateUserPerson creates a person record from the account and links it.
func (c *AdminController) CreateUserPerson(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := personActor(ctx, peopleCreateAbility, view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	back := view.At(idPath(usersPath+"/", id, ""))
	user, personID, err := c.accountPeople().Create(ctx, actorID, id)
	if err != nil {
		return personFailure(ctx, err, back, view.URL())
	}
	record(ctx, "user.person_linked", corecontracts.AuditSuccess, "user", user.ID, user.Name, []corecontracts.AuditChange{{Field: "person", After: personID}}, map[string]string{"created": "true"})
	return done(ctx, contractshttp.StatusCreated, tr(ctx, "person_record_created", map[string]any{"name": user.Name}), back, map[string]any{"person_id": personID})
}

// personFailure maps the link refusals to messages; others go to failure.
func personFailure(ctx contractshttp.Context, err error, back, index string) contractshttp.Response {
	key := ""
	switch {
	case errors.Is(err, usecases.ErrPersonAlreadyLinked), errors.Is(err, corecontracts.ErrMemberAccountLinked):
		key = "account_already_has_person"
	case errors.Is(err, corecontracts.ErrMemberPersonLinked):
		key = "person_already_has_account"
	case errors.Is(err, corecontracts.ErrMemberPersonMissing), errors.Is(err, usecases.ErrPersonNotVisible):
		key = "choose_a_person"
	case errors.Is(err, usecases.ErrOwnAccountLink):
		key = "own_account_link"
	case errors.Is(err, usecases.ErrPeopleUnavailable):
		return corehttp.NotFoundResponse(ctx)
	}
	if key != "" {
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, tr(ctx, key), corehttp.ResponseOptions{Redirect: back, Namespace: adminNamespace,
			Errors: map[string]string{"person_id": tr(ctx, key)}})
	}
	return failure(ctx, err, back, index, nil)
}
