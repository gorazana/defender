package providers

import (
	"context"
	"fmt"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/labels"
)

// UsersSearchKind is the accounts' kind in global search.
const UsersSearchKind = "access.users"

// searchDirectory returns the realm's account directory: the tenant's own
// members on a tenant host, the platform's accounts otherwise.
func searchDirectory(ctx context.Context) (contracts.UserDirectory, error) {
	if scope.From(ctx).Tenant != 0 {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		return users, err
	}
	return facades.Resolve[contracts.UserDirectory](contracts.UserDirectoryBinding)
}

// usersSearch offers accounts to global search for people who may open the
// user administration of their realm. It shows what the user list shows:
// name, email, status and roles.
func usersSearch() corecontracts.SearchProvider {
	statuses := []corecontracts.SearchOption{{Value: domain.StatusActive, Label: "access.status_active"}, {Value: domain.StatusInactive, Label: "access.inactive"}}
	return corecontracts.SearchProvider{Kind: UsersSearchKind, Labels: corecontracts.SearchLabels{One: "access.user", Many: "access.users"}, Icon: "members",
		Ability: "access.users.view", Realm: corecontracts.SearchAnyRealm,
		Facets: []corecontracts.SearchFacet{{Key: "status", Label: "access.status", Options: func(context.Context, corecontracts.SearchActor) ([]corecontracts.SearchOption, error) {
			return statuses, nil
		}}},
		Search: func(ctx context.Context, actor corecontracts.SearchActor, query corecontracts.SearchQuery) (corecontracts.SearchHits, error) {
			users, err := searchDirectory(ctx)
			if err != nil {
				return corecontracts.SearchHits{}, err
			}
			status := query.Facets["status"]
			if !domain.ValidStatus(status) {
				status = ""
			}
			page, err := users.Search(ctx, contracts.UserQuery{Search: query.Text, Status: status, Sort: contracts.SortName, Page: 1, PerPage: query.Limit})
			if err != nil {
				return corecontracts.SearchHits{}, err
			}
			hits := corecontracts.SearchHits{Total: int(page.Total), Results: make([]corecontracts.SearchResult, 0, len(page.Users))}
			for _, u := range page.Users {
				state := "access.status_active"
				if !u.Active() {
					state = "access.inactive"
				}
				roles := []string{}
				for _, r := range u.Roles {
					name := labels.RoleName(ctx, r.Name, r.DisplayName)
					if name == "" {
						name = r.Name
					}
					roles = append(roles, name)
				}
				result := corecontracts.SearchResult{ID: fmt.Sprint(u.ID), Title: u.Name, Snippet: u.Email, URL: fmt.Sprintf("/admin/users/%d", u.ID), UpdatedAt: u.UpdatedAt,
					Fields: []corecontracts.SearchField{{Label: "access.email", Value: u.Email}, {Label: "access.status", Value: state, Translate: true}}}
				if len(roles) > 0 {
					result.Fields = append(result.Fields, corecontracts.SearchField{Label: "access.roles", Value: strings.Join(roles, ", ")})
				}
				hits.Results = append(hits.Results, result)
			}
			return hits, nil
		}}
}
