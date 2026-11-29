package documents

import (
	"context"
	"slices"
	"github.com/gorazana/core/facades"
	"strconv"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
)

// ExportID identifies tenant accounts as a Data export source.
const (
	ExportID      = "access.tenant_accounts"
	ExportVersion = 1
)

// Export is the export-source view of tenant accounts. Every call checks
// Access's access.users.view for the actor in the tenant scope.
func (a *Accounts) Export() corecontracts.ExportSource { return source{a} }

type source struct{ *Accounts }

func (s source) Schema() corecontracts.ExportSchema {
	schema := corecontracts.ExportSchema{
		ID: ExportID, Version: ExportVersion, Owner: "access",
		Labels: labels("Accounts", "Comptes"),
		Notes:  labels("Accounts with their status and roles. Passwords and security data are never exported.", "Comptes avec leur statut et leurs rôles. Les mots de passe et données de sécurité ne sont jamais exportés."),
		Columns: []corecontracts.ExportColumn{
			{Key: "email", Labels: labels("Email", "Courriel"), Type: "email", Default: true},
			{Key: "full_name", Labels: labels("Full name", "Nom complet"), Type: "text", Default: true},
			{Key: "status", Labels: labels("Account status", "Statut du compte"), Type: "text", Default: true},
			{Key: "role", Labels: labels("Main role", "Rôle principal"), Type: "text"},
			{Key: "roles", Labels: labels("Roles", "Rôles"), Type: "text", Default: true},
		},
		Filters: []corecontracts.ExportFilter{
			{Key: "role", Labels: labels("Role", "Rôle")},
			{Key: "status", Labels: labels("Account status", "Statut du compte")},
		},
		Ability: "access.users.view",
		MaxRows: 20000,
	}
	schema.Columns = append(schema.Columns, corecontracts.DirectoryRegisterExportColumns()...)
	return schema
}

func (s source) projection(ctx context.Context, actor corecontracts.DataActor, users []domain.User) ([]string, map[uint]map[string]string, error) {
	people, err := facades.Resolve[corecontracts.PeopleDirectory](corecontracts.PeopleDirectoryBinding)
	if err != nil || people == nil {
		return nil, nil, nil
	}
	port, ok := people.(corecontracts.DirectoryRegister)
	if !ok {
		return nil, nil, nil
	}
	allowed, err := s.permitted(ctx, actor.UserID, "directory.people.view")
	if err != nil || !allowed {
		return nil, nil, err
	}
	links, err := facades.Resolve[corecontracts.AccountPersonLinks](corecontracts.AccountPersonLinksBinding)
	if err != nil || links == nil {
		return nil, nil, nil
	}
	ids := []uint{}
	for _, user := range users {
		ids = append(ids, user.ID)
	}
	var linked map[uint]string
	if len(ids) > 0 {
		linked, err = links.PeopleOf(ctx, ids)
		if err != nil {
			return nil, nil, err
		}
	}
	personIDs := []string{}
	for _, id := range linked {
		personIDs = append(personIDs, id)
	}
	cols, fields, err := port.RegisterFields(ctx, actor.UserID, personIDs)
	if err != nil {
		return nil, nil, err
	}
	out := map[uint]map[string]string{}
	for account, id := range linked {
		out[account] = fields[id]
	}
	return cols, out, nil
}
func (s source) SchemaFor(ctx context.Context, actor corecontracts.DataActor) (corecontracts.ExportSchema, error) {
	if err := s.check(ctx, actor); err != nil {
		return corecontracts.ExportSchema{}, err
	}
	cols, _, err := s.projection(ctx, actor, nil)
	if err != nil {
		return corecontracts.ExportSchema{}, err
	}
	schema := s.Schema()
	restricted := map[string]bool{}
	for _, col := range corecontracts.DirectoryRegisterExportColumns() {
		restricted[col.Key] = true
	}
	schema.Columns = slices.DeleteFunc(schema.Columns, func(col corecontracts.ExportColumn) bool {
		return restricted[col.Key] && !slices.Contains(cols, col.Key)
	})
	return schema, nil
}

func (s source) check(ctx context.Context, actor corecontracts.DataActor) error {
	allowed, err := s.permitted(ctx, actor.UserID, "access.users.view")
	if err != nil {
		return err
	}
	if !allowed {
		return corecontracts.ErrDataAccessDenied
	}
	return nil
}

func (s source) FilterOptions(ctx context.Context, actor corecontracts.DataActor, filter string) ([]corecontracts.ExportFilterOption, error) {
	if err := s.check(ctx, actor); err != nil {
		return nil, err
	}
	options, err := s.Accounts.FilterOptions(ctx, corecontracts.ReadActor{UserID: actor.UserID}, filter)
	if err != nil {
		return nil, err
	}
	out := make([]corecontracts.ExportFilterOption, 0, len(options))
	for _, option := range options {
		out = append(out, corecontracts.ExportFilterOption{Value: option.Value, Labels: option.Labels})
	}
	return out, nil
}

func (s source) Rows(ctx context.Context, actor corecontracts.DataActor, query corecontracts.ExportQuery) (corecontracts.ExportPage, error) {
	if err := s.check(ctx, actor); err != nil {
		return corecontracts.ExportPage{}, err
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return corecontracts.ExportPage{}, err
	}
	q := contracts.UserQuery{Sort: contracts.SortName, Page: max(query.Page, 1), PerPage: min(max(query.PerPage, 1), 100)}
	if role, err := strconv.ParseUint(strings.TrimSpace(query.Filters["role"]), 10, 64); err == nil {
		q.RoleID = uint(role)
	}
	if domain.ValidStatus(query.Filters["status"]) {
		q.Status = query.Filters["status"]
	}
	page, err := users.Search(ctx, q)
	if err != nil {
		return corecontracts.ExportPage{}, err
	}
	out := corecontracts.ExportPage{Total: int(page.Total), Rows: make([]corecontracts.ExportRow, 0, len(page.Users))}
	requested := false
	for _, col := range corecontracts.DirectoryRegisterExportColumns() {
		if slices.Contains(query.Columns, col.Key) {
			requested = true
			break
		}
	}
	var fields map[uint]map[string]string
	if requested {
		_, fields, err = s.projection(ctx, actor, page.Users)
		if err != nil {
			return corecontracts.ExportPage{}, err
		}
	}
	for _, user := range page.Users {
		values := accountValues(user, query.Columns)
		for _, col := range corecontracts.DirectoryRegisterExportColumns() {
			delete(values, col.Key)
			if slices.Contains(query.Columns, col.Key) {
				if value := fields[user.ID][col.Key]; value != "" {
					values[col.Key] = value
				}
			}
		}
		out.Rows = append(out.Rows, corecontracts.ExportRow(values))
	}
	return out, nil
}
