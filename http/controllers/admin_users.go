package controllers

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	corecontracts "github.com/gorazana/core/contracts"

	contractshttp "github.com/goravel/framework/contracts/http"

	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

const usersPath = "/admin/users"

// userRow is one directory row with its prepared row menu.
type userRow struct {
	ID           uint
	Name         string
	Email        string
	Status       string
	Roles        []string
	LastSignInAt *time.Time
	CreatedAt    time.Time
	IsSelf       bool
	ViewURL      string
	Menu         map[string]any
}

// readUserQuery reads the directory's filters, sort and paging from the URL.
func readUserQuery(ctx contractshttp.Context) (contracts.UserQuery, listView) {
	request := ctx.Request()
	query := contracts.UserQuery{Search: request.Query("q"), Status: request.Query("status"), Sort: request.Query("sort"), Page: corehttp.PageNumber(ctx)}
	if len(query.Search) > 100 {
		query.Search = query.Search[:100]
	}
	if role, err := strconv.ParseUint(request.Query("role"), 10, strconv.IntSize); err == nil {
		query.RoleID = uint(role)
	}
	query.PerPage, _ = strconv.Atoi(request.Query("per_page"))
	query = usecases.NormalizeUserQuery(query)
	values := url.Values{}
	values.Set("q", query.Search)
	values.Set("status", query.Status)
	if query.RoleID != 0 {
		values.Set("role", strconv.FormatUint(uint64(query.RoleID), 10))
	}
	if query.Sort != contracts.DefaultUserSort {
		values.Set("sort", query.Sort)
	}
	if query.PerPage != usecases.DefaultPerPage {
		values.Set("per_page", strconv.Itoa(query.PerPage))
	}
	if query.Page > 1 {
		values.Set("page", strconv.Itoa(query.Page))
	}
	return query, newListView(usersPath, values)
}

var userSorts = []struct{ key, label string }{
	{contracts.SortName, "sort_name_asc"},
	{contracts.SortNameDesc, "sort_name_desc"},
	{contracts.SortEmail, "email"},
	{contracts.SortLastActive, "last_active"},
	{contracts.SortNewest, "sort_newest"},
}

func accountRegisterFields(ctx contractshttp.Context, actorID uint, users []domain.User) ([]string, map[uint]map[string]string) {
	out := map[uint]map[string]string{}
	if scope.From(ctx).Tenant == 0 {
		return nil, out
	}
	links, err := facades.Resolve[contracts.AccountPersonLinks](contracts.AccountPersonLinksBinding)
	if err != nil || links == nil {
		return nil, out
	}
	ids := make([]uint, 0, len(users))
	for _, user := range users {
		ids = append(ids, user.ID)
	}
	if len(ids) == 0 {
		cols, _ := corehttp.RegisterFields(ctx, actorID, nil)
		return cols, out
	}
	linked, err := links.PeopleOf(ctx, ids)
	if err != nil {
		return nil, out
	}
	people := make([]string, 0, len(linked))
	for _, id := range linked {
		people = append(people, id)
	}
	cols, fields := corehttp.RegisterFields(ctx, actorID, people)
	for id, person := range linked {
		out[id] = fields[person]
	}
	return cols, out
}
func accountRegister(ctx contractshttp.Context, actorID uint) corehttp.RegisterView {
	cols, _ := accountRegisterFields(ctx, actorID, nil)
	schema := []corehttp.RegisterColumn{}
	for _, key := range []string{"name", "email", "status", "roles", "last-active", "created"} {
		label := strings.ReplaceAll(key, "-", "_")
		col := corehttp.RegisterText(key, tr(ctx, label))
		if key == "created" || key == "last-active" {
			col.Kind = "date"
		}
		schema = append(schema, col)
	}
	schema = append(schema, corehttp.RegisterPersonColumns(ctx, cols)...)
	return corehttp.ReadRegister(ctx, schema)
}
func accountRegisterValues(ctx contractshttp.Context, user domain.User, fields map[string]string) map[string]string {
	roles := []string{}
	for _, role := range user.Roles {
		roles = append(roles, roleDisplayName(ctx, role.DisplayName, role.Name))
	}
	last := ""
	if user.LastSignInAt != nil {
		last = user.LastSignInAt.UTC().Format("2006-01-02")
	}
	return corehttp.RegisterValues(map[string]string{"name": user.Name, "email": user.Email, "status": user.Status, "roles": strings.Join(roles, ", "), "last-active": last, "created": user.CreatedAt.UTC().Format("2006-01-02")}, fields)
}
func (c *AdminController) registerUsers(ctx contractshttp.Context, query contracts.UserQuery, actorID uint, register corehttp.RegisterView) (contracts.UserPage, error) {
	if !register.Active() {
		return c.users.List(ctx, query)
	}
	type row struct {
		user   domain.User
		fields map[string]string
	}
	read := func(number, size int) ([]row, int, error) {
		q := query
		q.Page = number
		q.PerPage = size
		page, err := c.users.List(ctx, q)
		if err != nil {
			return nil, 0, err
		}
		_, fields := accountRegisterFields(ctx, actorID, page.Users)
		out := make([]row, 0, len(page.Users))
		for _, user := range page.Users {
			out = append(out, row{user, fields[user.ID]})
		}
		return out, int(page.Total), nil
	}
	rows, total, err := corehttp.RegisterPage(ctx, register, query.Page, query.PerPage, read, func(r row) map[string]string { return accountRegisterValues(ctx, r.user, r.fields) })
	if err != nil {
		return contracts.UserPage{}, err
	}
	users := make([]domain.User, 0, len(rows))
	for _, r := range rows {
		users = append(users, r.user)
	}
	return contracts.UserPage{Users: users, Total: int64(total)}, nil
}

// userList loads the directory page behind every Users page, including drawers.
func (c *AdminController) userList(ctx contractshttp.Context) (contracts.UserPage, listView, []contracts.RoleSummary, error) {
	query, view := readUserQuery(ctx)
	actorID, err := signedIn(ctx)
	if err != nil {
		return contracts.UserPage{}, view, nil, err
	}
	register := accountRegister(ctx, actorID)
	view.values = register.Query(view.values)
	page, err := c.registerUsers(ctx, query, actorID, register)
	if err != nil {
		return page, view, nil, err
	}
	roles, err := c.roles.List(ctx)
	if err != nil {
		return page, view, nil, err
	}
	return page, view, roles, nil
}

func (c *AdminController) Users(ctx contractshttp.Context) contractshttp.Response {
	frame, _, denied := c.open(ctx, "access.users.view", tr(ctx, "users"), "users")
	if denied != nil {
		return denied
	}
	page, view, roles, err := c.userList(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	pageProps, err := c.usersPageProps(ctx, page, view, roles, realmAccount(ctx), nil)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"data": page.Users, "total": page.Total}, corehttp.ResponseOptions{
		Component: "access/admin/Users",
		Props:     pageProps,
		Frame:     frame,
		Form:      adminNamespace,
	})
}

// ShowUser opens the profile drawer over the directory.
func (c *AdminController) ShowUser(ctx contractshttp.Context) contractshttp.Response {
	// API clients get the one record: no directory page, drawer or shell.
	if corehttp.WantsJSON(ctx) {
		if denied := canRead(ctx, "access.users.view"); denied != nil {
			return denied
		}
		id, err := requests.RouteID(ctx, "id")
		if err != nil {
			return failure(ctx, err, usersPath, usersPath, nil)
		}
		user, err := c.users.Get(ctx, id)
		if err != nil {
			return failure(ctx, err, usersPath, usersPath, nil)
		}
		return corehttp.SuccessResponse(ctx, map[string]any{"data": user})
	}
	frame, _, denied := c.open(ctx, "access.users.view", tr(ctx, "user"), "users")
	if denied != nil {
		return denied
	}
	page, view, roles, err := c.userList(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	user, err := c.users.Get(ctx, id)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	manageable, err := c.users.CanManage(ctx, realmAccount(ctx), user)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}
	base := idPath(usersPath+"/", id, "")
	frame.Title = user.Name + " · Users · Access"
	frame.AddCrumb(user.Name, view.At(base))

	drawer := c.buildUserViewDrawer(ctx, realmAccount(ctx), user, manageable, view)
	pageProps, err := c.usersPageProps(ctx, page, view, roles, realmAccount(ctx), drawer)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"data": user}, corehttp.ResponseOptions{
		Component: "access/admin/Users",
		Props:     pageProps,
		Frame:     frame,
		Form:      adminNamespace,
	})
}

func (c *AdminController) CreateUser(ctx contractshttp.Context) contractshttp.Response {
	frame, _, denied := c.open(ctx, "access.users.create", tr(ctx, "new_user"), "users")
	if denied != nil {
		return denied
	}
	page, view, roles, err := c.userList(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	frame.AddCrumb(corehttp.Text(ctx, "access.new_user", nil), "")
	return c.userForm(ctx, frame, realmAccount(ctx), nil, view, page, roles)
}

func (c *AdminController) EditUser(ctx contractshttp.Context) contractshttp.Response {
	frame, _, denied := c.open(ctx, "access.users.update", tr(ctx, "edit_user"), "users")
	if denied != nil {
		return denied
	}
	page, view, roles, err := c.userList(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	user, err := c.users.Get(ctx, id)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	if manageable, err := c.users.CanManage(ctx, realmAccount(ctx), user); err != nil || !manageable {
		if err == nil {
			err = usecases.ErrProtectedAccess
		}
		return failure(ctx, err, view.At(idPath(usersPath+"/", id, "")), view.URL(), nil)
	}
	frame.Title = tr(ctx, "edit_named", map[string]any{"name": user.Name}) + " · " + tr(ctx, "users") + " · " + tr(ctx, "app_name")
	frame.AddCrumb(user.Name, view.At(idPath(usersPath+"/", id, "")))
	frame.AddCrumb(corehttp.Text(ctx, "access.edit", nil), "")
	return c.userForm(ctx, frame, realmAccount(ctx), user, view, page, roles)
}

func (c *AdminController) userForm(ctx contractshttp.Context, frame *corehttp.Frame, actorID uint, user *domain.User, view listView, page contracts.UserPage, listRoles []contracts.RoleSummary) contractshttp.Response {
	grantable, err := c.users.Grantable(ctx, actorID)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}
	old := oldInput(ctx)
	name, email, status := "", "", domain.StatusActive
	var roleIDs, permissionIDs []uint
	if user != nil {
		name, email, status = user.Name, user.Email, user.Status
		for _, role := range user.Roles {
			roleIDs = append(roleIDs, role.ID)
		}
		for _, permission := range user.Permissions {
			permissionIDs = append(permissionIDs, permission.ID)
		}
	}
	status = oldValue(old, "status", status)
	roles, groups := accessOptions(ctx, grantable, selection(old, "roles", roleIDs), selection(old, "permissions", permissionIDs))

	drawer := c.buildUserFormDrawer(ctx, actorID, user, name, email, status, old, roles, groups, view)
	pageProps, err := c.usersPageProps(ctx, page, view, listRoles, actorID, drawer)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}

	return corehttp.SuccessResponse(ctx, map[string]any{"data": map[string]any{"roles": roles, "permissions": groups}}, corehttp.ResponseOptions{
		Component: "access/admin/Users",
		Props:     pageProps,
		Frame:     frame,
		Form:      adminNamespace,
	})
}

func (c *AdminController) usersPageProps(ctx contractshttp.Context, page contracts.UserPage, view listView, roles []contracts.RoleSummary, actorID uint, drawer *props.UserDrawer) (props.UsersPage, error) {
	query, _ := readUserQuery(ctx)
	gate := facades.Gate(ctx)
	canCreate, canUpdate, canDelete := gate.Allows("access.users.create", nil), gate.Allows("access.users.update", nil), gate.Allows("access.users.delete", nil)

	personColumns, personFields := accountRegisterFields(ctx, actorID, page.Users)
	register := accountRegister(ctx, actorID)
	rows := make([]props.UserRowView, 0, len(page.Users))
	for _, user := range page.Users {
		roleNames := []string{}
		for _, role := range user.Roles {
			roleNames = append(roleNames, roleDisplayName(ctx, role.DisplayName, role.Name))
		}
		base := idPath(usersPath+"/", user.ID, "")
		viewURL := view.At(base)
		isSelf := user.ID == actorID

		items := []props.UserActionItem{
			{Label: corehttp.Text(ctx, "access.view", nil), Glyph: "view", HRef: viewURL},
		}
		if canUpdate {
			items = append(items,
				props.UserActionItem{Label: corehttp.Text(ctx, "access.edit", nil), Glyph: "edit", HRef: view.At(base + "/edit")},
				props.UserActionItem{Label: corehttp.Text(ctx, "access.manage_access", nil), Glyph: "key", HRef: view.At(base+"/edit") + "#access"},
			)
		}
		if canUpdate && !isSelf {
			if user.Active() {
				items = append(items, props.UserActionItem{
					Separator:    true,
					Label:        corehttp.Text(ctx, "access.deactivate", nil),
					Glyph:        "ban",
					Intent:       "danger",
					Action:       base + "/status",
					Fields:       map[string]string{"status": domain.StatusInactive, "return": view.URL()},
					Confirm:      tr(ctx, "confirm_deactivate", map[string]any{"name": user.Name}),
					ConfirmLabel: corehttp.Text(ctx, "access.deactivate", nil),
				})
			} else {
				items = append(items, props.UserActionItem{
					Separator: true,
					Label:     corehttp.Text(ctx, "access.activate", nil),
					Glyph:     "check-circle",
					Action:    base + "/status",
					Fields:    map[string]string{"status": domain.StatusActive, "return": view.URL()},
				})
			}
		}
		if canDelete && !isSelf {
			items = append(items, props.UserActionItem{
				Label:        corehttp.Text(ctx, "access.delete", nil),
				Glyph:        "delete",
				Intent:       "danger",
				Action:       base + "/delete",
				Fields:       map[string]string{"return": view.URL()},
				Confirm:      tr(ctx, "confirm_delete_user", map[string]any{"name": user.Name}),
				ConfirmLabel: corehttp.Text(ctx, "access.delete_account", nil),
			})
		}

		var lastActive *string
		var lastActiveAt *string
		if user.LastSignInAt != nil {
			ago := corehttp.Ago(*user.LastSignInAt, time.Now())
			lastActive = &ago
			iso := user.LastSignInAt.UTC().Format(time.RFC3339)
			lastActiveAt = &iso
		}

		rows = append(rows, props.UserRowView{
			PersonFields: personFields[user.ID],
			ID:           user.ID,
			Key:          idValue(user.ID),
			Name:         user.Name,
			Email:        user.Email,
			Status:       user.Status,
			Roles:        roleNames,
			LastActive:   lastActive,
			LastActiveAt: lastActiveAt,
			CreatedAt:    user.CreatedAt.Format("2 Jan 2006"),
			CreatedAtISO: user.CreatedAt.UTC().Format(time.RFC3339),
			ViewURL:      viewURL,
			Menu:         items,
			IsSelf:       isSelf,
		})
	}

	statusOptions := []props.FilterOptionView{
		{Value: "", Label: corehttp.Text(ctx, "access.all_statuses", nil), Selected: query.Status == ""},
		{Value: domain.StatusActive, Label: corehttp.Text(ctx, "access.active", nil), Selected: query.Status == domain.StatusActive},
		{Value: domain.StatusInactive, Label: corehttp.Text(ctx, "access.inactive", nil), Selected: query.Status == domain.StatusInactive},
	}
	roleOptions := []props.FilterOptionView{
		{Value: "", Label: corehttp.Text(ctx, "access.all_roles", nil), Selected: query.RoleID == 0},
	}
	var chips []props.FilterChipView
	filters := 0
	if query.Status != "" {
		filters++
		chips = append(chips, props.FilterChipView{Label: tr(ctx, "chip_status", map[string]any{"status": tr(ctx, "status_"+query.Status)}), HRef: view.Without("status")})
	}
	var bulkRoles []props.BulkRoleOption
	for _, role := range roles {
		name := roleDisplayName(ctx, role.DisplayName, role.Name)
		id := strconv.FormatUint(uint64(role.ID), 10)
		roleOptions = append(roleOptions, props.FilterOptionView{
			Value:    id,
			Label:    name + " (" + strconv.FormatInt(role.Users, 10) + ")",
			Selected: role.ID == query.RoleID,
		})
		if role.ID == query.RoleID {
			filters++
			chips = append(chips, props.FilterChipView{Label: tr(ctx, "chip_role", map[string]any{"role": name}), HRef: view.Without("role")})
		}
	}
	if canUpdate {
		grantable, err := c.users.Grantable(ctx, actorID)
		if err == nil {
			for _, role := range grantable.Roles {
				if role.Allowed {
					bulkRoles = append(bulkRoles, props.BulkRoleOption{
						Value: "role:" + strconv.FormatUint(uint64(role.ID), 10),
						Label: roleDisplayName(ctx, role.DisplayName, role.Name),
					})
				}
			}
		}
	}
	sortOptions := make([]props.SortOptionView, 0, len(userSorts))
	sortLabel := ""
	for _, sort := range userSorts {
		sortOptions = append(sortOptions, props.SortOptionView{
			Value:    sort.key,
			Label:    tr(ctx, sort.label),
			Selected: sort.key == query.Sort,
		})
		if sort.key == query.Sort {
			sortLabel = tr(ctx, sort.label)
		}
	}
	nameSort := contracts.SortName
	if query.Sort == contracts.SortName {
		nameSort = contracts.SortNameDesc
	}

	exportValues := url.Values{}
	for _, key := range []string{"q", "status", "role", "sort"} {
		if value := view.values.Get(key); value != "" {
			exportValues.Set(key, value)
		}
	}
	exportValues = register.Query(exportValues)
	paginationView := corehttp.Pagination(usersPath, view.values, query.Page, query.PerPage, page.Total, usecases.PerPageOptions...)
	paginationView.Noun = "users"

	filterMenu := props.FilterMenuView{
		Label: corehttp.Text(ctx, "access.filters", nil),
		Glyph: "filter",
		Form:  "users-query",
		Count: filters,
		Clear: newListView(usersPath, url.Values{"q": {query.Search}}).URL(),
		Groups: []props.FilterGroupView{
			{Legend: corehttp.Text(ctx, "access.status", nil), Name: "status", Options: statusOptions},
			{Legend: corehttp.Text(ctx, "access.role", nil), Name: "role", Options: roleOptions},
		},
	}

	sortMenu := props.SortMenuView{
		Label:   corehttp.Text(ctx, "access.sort", nil),
		Glyph:   "sort",
		Form:    "users-query",
		Current: sortLabel,
		Active:  query.Sort != contracts.DefaultUserSort,
		Groups: []props.SortGroupView{
			{Legend: corehttp.Text(ctx, "access.sort_by", nil), Name: "sort", Options: sortOptions},
		},
	}

	columns := []props.UserColumnView{
		{Key: "name", Label: corehttp.Text(ctx, "access.name", nil), Sort: nameSort, Sortable: true, Active: query.Sort == contracts.SortName || query.Sort == contracts.SortNameDesc, Desc: query.Sort == contracts.SortNameDesc},
		{Key: "email", Label: corehttp.Text(ctx, "access.email", nil), Sort: contracts.SortEmail, Sortable: true, Active: query.Sort == contracts.SortEmail},
		{Key: "status", Label: corehttp.Text(ctx, "access.status", nil)},
		{Key: "roles", Label: corehttp.Text(ctx, "access.roles", nil)},
		{Key: "last-active", Label: corehttp.Text(ctx, "access.last_active", nil), Sort: contracts.SortLastActive, Sortable: true, Active: query.Sort == contracts.SortLastActive, Desc: true},
		{Key: "created", Label: corehttp.Text(ctx, "access.created", nil), Sort: contracts.SortNewest, Sortable: true, Active: query.Sort == contracts.SortNewest, Desc: true},
	}

	can := props.UserAbilities{
		Create: canCreate,
		Update: canUpdate,
		Delete: canDelete,
		Bulk:   canUpdate,
	}

	inviteHelpURL := ""
	registry, err := module.Of(facades.App())
	if err != nil {
		return props.UsersPage{}, err
	}
	helpRoute, err := registry.NamedRoute("help.article_page")
	if err == nil {
		inviteHelpURL, err = helpRoute.Build(module.Params{"article": "access.invite"}, nil)
		if err != nil {
			return props.UsersPage{}, err
		}
	} else if errs.KindOf(err) != errs.NotFound {
		return props.UsersPage{}, err
	}
	invitations, err := c.pendingInvitations(ctx, view)
	if err != nil {
		return props.UsersPage{}, err
	}
	return props.UsersPage{
		LinkReveal:    pullLinkReveal(ctx),
		Invitations:   invitations,
		Rows:          rows,
		Total:         page.Total,
		Query:         props.UserQueryView{Search: query.Search, Status: query.Status, RoleID: query.RoleID, Sort: query.Sort, Page: query.Page, PerPage: query.PerPage},
		PersonColumns: personColumns,
		Register:      &register,
		Columns:       columns,
		Pagination:    paginationView,
		Can:           can,
		CreateURL:     view.At(usersPath + "/create"),
		ListURL:       view.URL(),
		ExportURL:     newListView(usersPath+"/export", exportValues).URL(),
		FilterMenu:    filterMenu,
		FilterChips:   chips,
		SortMenu:      sortMenu,
		BulkRoles:     bulkRoles,
		Drawer:        drawer,
		CloseURL:      view.URL(),
		InviteHelpURL: inviteHelpURL,
	}, nil
}

func (c *AdminController) buildUserViewDrawer(ctx contractshttp.Context, actorID uint, user *domain.User, manageable bool, view listView) *props.UserDrawer {
	gate := facades.Gate(ctx)
	isSelf := user.ID == actorID
	userRoles := []string{}
	for _, role := range user.Roles {
		userRoles = append(userRoles, roleDisplayName(ctx, role.DisplayName, role.Name))
	}
	base := idPath(usersPath+"/", user.ID, "")
	effectiveGroups := groupPermissions(ctx, user.EffectivePermissions())
	effective := []props.PermissionGroupView{}
	for _, eg := range effectiveGroups {
		groupView := props.PermissionGroupView{
			Key:    eg.Module,
			Module: eg.Module,
		}
		for _, p := range eg.Permissions {
			groupView.Permissions = append(groupView.Permissions, props.PermissionItemView{
				ID:          p.ID,
				Value:       idValue(p.ID),
				Name:        p.Name,
				Description: p.Description,
			})
		}
		effective = append(effective, groupView)
	}

	directPerms := []props.PermissionItemView{}
	for _, p := range user.Permissions {
		directPerms = append(directPerms, props.PermissionItemView{
			ID:          p.ID,
			Value:       idValue(p.ID),
			Name:        p.Name,
			Description: p.Description,
		})
	}

	var lastActive *string
	var lastActiveAt *string
	if user.LastSignInAt != nil {
		ago := corehttp.Ago(*user.LastSignInAt, time.Now())
		lastActive = &ago
		iso := user.LastSignInAt.UTC().Format(time.RFC3339)
		lastActiveAt = &iso
	}

	viewData := &props.UserViewData{
		ExternalLinksURL:  "/api/admin/users/" + strconv.FormatUint(uint64(user.ID), 10) + "/external-identities",
		ID:                user.ID,
		Name:              user.Name,
		Email:             user.Email,
		Status:            user.Status,
		Active:            user.Active(),
		LastActive:        lastActive,
		LastActiveAt:      lastActiveAt,
		CreatedAt:         user.CreatedAt.Format("2 Jan 2006"),
		UpdatedAt:         user.UpdatedAt.Format("2 Jan 2006, 15:04"),
		CreatedAtISO:      user.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAtISO:      user.UpdatedAt.UTC().Format(time.RFC3339),
		Roles:             userRoles,
		Effective:         effective,
		DirectPermissions: directPerms,
		DirectCount:       len(user.Permissions),
		Manageable:        manageable,
		CanEdit:           manageable && gate.Allows("access.users.update", nil),
		CanChangeStatus:   manageable && !isSelf && gate.Allows("access.users.update", nil),
		CanDelete:         manageable && !isSelf && gate.Allows("access.users.delete", nil),
		EditURL:           view.At(base + "/edit"),
		StatusAction:      base + "/status",
		DeleteAction:      base + "/delete",
	}

	if user.Status == domain.StatusInvited && manageable && !isSelf && gate.Allows("access.users.invite", nil) {
		viewData.InviteAction = base + "/invitation"
		viewData.WithdrawAction = base + "/invitation/withdraw"
	}
	if user.Active() && manageable && !isSelf && gate.Allows("access.users.reset_password", nil) {
		viewData.ResetLinkAction = base + "/reset-link"
		if pending, mailed := c.resetPending(ctx, user.ID); pending {
			viewData.CancelResetAction = base + "/reset-link/cancel"
			viewData.ResetMailed = mailed
		}
	}
	if user.TwoFactorAt != nil && manageable && !isSelf && gate.Allows("access.users.reset_mfa", nil) {
		viewData.ResetTwoFactorAction = base + "/two-factor/reset"
	}
	viewData.Person = c.userPerson(ctx, user, manageable, view)

	return &props.UserDrawer{
		Kind:     "view",
		Title:    user.Name,
		Subtitle: user.Email,
		CloseURL: view.URL(),
		Details:  viewData,
	}
}

func (c *AdminController) buildUserFormDrawer(ctx contractshttp.Context, actorID uint, user *domain.User, name, email, status string, old map[string]any, roleOpts []roleOption, permGroups []permissionGroup, view listView) *props.UserDrawer {
	isSelf := user != nil && user.ID == actorID
	creating := user == nil

	var roleViews []props.RoleOptionView
	for _, r := range roleOpts {
		roleViews = append(roleViews, props.RoleOptionView{
			ID:            r.ID,
			Value:         idValue(r.ID),
			Name:          r.Name,
			Description:   r.Description,
			Permissions:   r.Permissions,
			Checked:       r.Checked,
			Disabled:      r.Disabled,
			PermissionIDs: r.PermissionIDs,
		})
	}

	var groupViews []props.PermissionGroupView
	for _, g := range permGroups {
		gv := props.PermissionGroupView{
			Key:      g.Key,
			Module:   g.Module,
			Selected: g.Selected,
		}
		for _, p := range g.Permissions {
			gv.Permissions = append(gv.Permissions, props.PermissionItemView{
				ID:          p.ID,
				Value:       idValue(p.ID),
				Name:        p.Name,
				Description: p.Description,
				Checked:     p.Checked,
				Disabled:    p.Disabled,
				Inherited:   p.Inherited,
			})
		}
		groupViews = append(groupViews, gv)
	}

	statusOptions := []props.SelectOptionView{
		{Value: domain.StatusActive, Label: tr(ctx, "active_can_sign_in"), Selected: status == domain.StatusActive},
		{Value: domain.StatusInactive, Label: tr(ctx, "inactive_sign_in_blocked"), Selected: status == domain.StatusInactive},
	}

	action := usersPath
	title := tr(ctx, "new_user")
	subtitle := tr(ctx, "new_user_subtitle")
	if !creating {
		action = idPath(usersPath+"/", user.ID, "")
		title = tr(ctx, "edit_user")
		subtitle = tr(ctx, "edit_user_subtitle")
	}

	formData := &props.UserFormData{
		Creating:         creating,
		IsSelf:           isSelf,
		Name:             oldValue(old, "name", name),
		Email:            oldValue(old, "email", email),
		Status:           status,
		StatusOptions:    statusOptions,
		RoleOptions:      roleViews,
		PermissionGroups: groupViews,
		Action:           action,
		ReturnURL:        view.URL(),
		MailReady:        creating && security.MailReady(ctx),
	}

	kind := "create"
	if !creating {
		kind = "edit"
	}

	return &props.UserDrawer{
		Kind:     kind,
		Title:    title,
		Subtitle: subtitle,
		CloseURL: view.URL(),
		Form:     formData,
	}
}

// StoreUser creates an invited account and issues its invitation link,
// shown once to the creator and emailed when mail is delivered (ADR-23
// R62.4). Nobody chooses or sees another person's password.
func (c *AdminController) StoreUser(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.create", view.URL())
	if denied != nil {
		return denied
	}
	if denied := peopleOnlyResponse(ctx, view.URL()); denied != nil {
		return denied
	}
	form := view.At(usersPath + "/create")
	input, err := requests.ParseUser(ctx, true)
	if err != nil {
		return failure(ctx, err, form, view.URL(), nil)
	}
	user, err := c.users.Create(ctx, actorID, input)
	if err != nil {
		return failure(ctx, err, form, view.URL(), userOld(input))
	}
	record(ctx, "user.created", corecontracts.AuditSuccess, "user", user.ID, user.Name, userChanges(nil, user), nil)
	link, err := c.recovery.IssueInvite(ctx, user, usecases.ShowAndMail)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	return revealLink(ctx, contractshttp.StatusCreated, linkMessage(ctx, "user_invited", user, link), view.URL(), user, user, link)
}

// linkMessage confirms an issued link and says whether it was also emailed.
func linkMessage(ctx contractshttp.Context, key string, user *domain.User, link usecases.Link) string {
	if link.Mailed {
		key += "_mailed"
	}
	return tr(ctx, key, map[string]any{"name": user.Name, "email": user.Email})
}

// peopleOnlyResponse refuses a bearer API credential: a link is returned
// only to a person (ADR-23 R62.1).
func peopleOnlyResponse(ctx contractshttp.Context, back string) contractshttp.Response {
	if scope.From(ctx).Actor.Kind == scope.Service {
		return corehttp.FailedResponse(ctx, contractshttp.StatusForbidden, tr(ctx, "link_people_only"), corehttp.ResponseOptions{Redirect: back, Namespace: adminNamespace})
	}
	return nil
}

// linkActor is the request's actor for a link action: its account, or a
// support session whose authority is its session's grants only (ADR-23
// R62.4).
func linkActor(ctx contractshttp.Context, actorID uint) usecases.LinkActor {
	if scope.From(ctx).Actor.Kind == scope.Support {
		return usecases.LinkActor{Holds: func(_ context.Context, permission string) (bool, error) {
			return security.Permissions{}.Allows(ctx, permission)
		}}
	}
	return usecases.LinkActor{Account: actorID}
}

// pendingInvitations lists the realm's pending invitations for a viewer who
// may manage invitations (no link: links are shown only once).
func (c *AdminController) pendingInvitations(ctx contractshttp.Context, view listView) ([]props.PendingInvitationView, error) {
	if !facades.Gate(ctx).Allows("access.users.invite", nil) {
		return nil, nil
	}
	pending, err := c.users.Pending(ctx, c.recovery, contracts.TokenInvite)
	if err != nil {
		return nil, err
	}
	out := make([]props.PendingInvitationView, 0, len(pending))
	for _, p := range pending {
		base := idPath(usersPath+"/", p.User.ID, "")
		out = append(out, props.PendingInvitationView{ID: p.User.ID, Key: idValue(p.User.ID), Name: p.User.Name, Email: p.User.Email,
			IssuedAt: p.IssuedAt.UTC().Format(time.RFC3339), ExpiresAt: p.Expires.UTC().Format(time.RFC3339), Mailed: p.Mailed, ViewURL: view.At(base),
			NewLinkAction: base + "/invitation", WithdrawAction: base + "/invitation/withdraw"})
	}
	return out, nil
}

// resetPending reports whether the account has a pending reset link and
// whether that link was emailed (ADR-23 R64.3 §4).
func (c *AdminController) resetPending(ctx contractshttp.Context, id uint) (pending, mailed bool) {
	links, err := c.users.Pending(ctx, c.recovery, contracts.TokenReset)
	if err != nil {
		return false, false
	}
	for _, p := range links {
		if p.User.ID == id {
			return true, p.Mailed
		}
	}
	return false, false
}

// ResetTwoFactor turns off another account's two-step verification so its
// owner can enrol again (for a lost device). Audited; the owner is told.
func (c *AdminController) ResetTwoFactor(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.reset_mfa", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	if id == actorID {
		return failure(ctx, usecases.ErrProtectedAccess, view.URL(), view.URL(), nil)
	}
	user, err := c.users.Manageable(ctx, actorID, id)
	if err == nil {
		err = c.twoFactor.Reset(ctx, user.ID)
	}
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	record(ctx, "user.two_factor_reset", corecontracts.AuditSuccess, "user", user.ID, user.Name, []corecontracts.AuditChange{{Field: "two_factor", Before: "on", After: "off"}}, nil)
	if notifier, err := facades.Resolve[corecontracts.Notifier](corecontracts.NotifierBinding); err == nil {
		_ = notifier.Notify(ctx, corecontracts.Notice{Type: "access.two_factor_changed", Recipients: []uint{user.ID}, DedupeKey: "two-factor:" + time.Now().UTC().Format(time.RFC3339Nano)})
	}
	return done(ctx, contractshttp.StatusOK, tr(ctx, "two_step_verification_was_reset", map[string]any{"name": user.Name}), view.URL(), nil)
}

// linkRequest reads the route's account for a link action that needs
// permission; Service actors are refused.
func (c *AdminController) linkRequest(ctx contractshttp.Context, permission string) (usecases.LinkActor, uint, listView, contractshttp.Response) {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, permission, view.URL())
	if denied != nil {
		return usecases.LinkActor{}, 0, view, denied
	}
	if denied := peopleOnlyResponse(ctx, view.URL()); denied != nil {
		return usecases.LinkActor{}, 0, view, denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return usecases.LinkActor{}, 0, view, failure(ctx, err, view.URL(), view.URL(), nil)
	}
	return linkActor(ctx, actorID), id, view, nil
}

// ResendInvitation issues a new invitation link for an invited account,
// shown once; every earlier link stops working (ADR-23 R62.4).
func (c *AdminController) ResendInvitation(ctx contractshttp.Context) contractshttp.Response {
	who, id, view, denied := c.linkRequest(ctx, "access.users.invite")
	if denied != nil {
		return denied
	}
	user, link, err := c.users.InvitationLink(ctx, who, id, c.recovery)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	return revealLink(ctx, contractshttp.StatusOK, linkMessage(ctx, "invitation_link_issued", user, link), view.URL(), nil, user, link)
}

// WithdrawInvitation withdraws a pending invitation: its links stop working
// and the invited account is deleted.
func (c *AdminController) WithdrawInvitation(ctx contractshttp.Context) contractshttp.Response {
	who, id, view, denied := c.linkRequest(ctx, "access.users.invite")
	if denied != nil {
		return denied
	}
	user, err := c.users.WithdrawInvitation(ctx, who, id, c.recovery)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	// The link use case audited access.link.revoked and access.user.deleted.
	unlinkPerson(ctx, user.ID, realmAccount(ctx))
	return done(ctx, contractshttp.StatusOK, tr(ctx, "invitation_withdrawn", map[string]any{"name": user.Name}), view.URL(), nil)
}

// SendResetLink sends another account a password reset link, shown once to
// the administrator and emailed when mail is delivered (ADR-23 R62.4). The
// person chooses their own password; every session of the account ends
// when they do.
func (c *AdminController) SendResetLink(ctx contractshttp.Context) contractshttp.Response {
	who, id, view, denied := c.linkRequest(ctx, "access.users.reset_password")
	if denied != nil {
		return denied
	}
	user, link, err := c.users.ResetLink(ctx, who, id, c.recovery)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	return revealLink(ctx, contractshttp.StatusOK, linkMessage(ctx, "reset_link_issued", user, link), view.URL(), nil, user, link)
}

// CancelResetLink withdraws another account's pending reset link.
func (c *AdminController) CancelResetLink(ctx contractshttp.Context) contractshttp.Response {
	who, id, view, denied := c.linkRequest(ctx, "access.users.reset_password")
	if denied != nil {
		return denied
	}
	user, _, err := c.users.CancelResetLink(ctx, who, id, c.recovery)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	return done(ctx, contractshttp.StatusOK, tr(ctx, "reset_link_cancelled", map[string]any{"name": user.Name}), view.URL(), nil)
}

func (c *AdminController) UpdateUser(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.update", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	form := view.At(idPath(usersPath+"/", id, "/edit"))
	input, err := requests.ParseUser(ctx, false)
	if err != nil {
		return failure(ctx, err, form, view.URL(), nil)
	}
	before, _ := c.users.Get(ctx, id)
	user, err := c.users.Update(ctx, actorID, id, input)
	if err != nil {
		return failure(ctx, err, form, view.URL(), userOld(input))
	}
	record(ctx, "user.updated", corecontracts.AuditSuccess, "user", user.ID, user.Name, userChanges(before, user), nil)
	return done(ctx, contractshttp.StatusOK, tr(ctx, "changes_saved", map[string]any{"name": user.Name}), view.URL(), user)
}

// UserStatus activates or deactivates one account from its row menu or drawer.
func (c *AdminController) UserStatus(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.update", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	status := ctx.Request().Input("status")
	before, _ := c.users.Get(ctx, id)
	if _, err := c.users.SetStatus(ctx, actorID, []uint{id}, status); err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	user, err := c.users.Get(ctx, id)
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	record(ctx, "user.status_changed", corecontracts.AuditSuccess, "user", user.ID, user.Name, userChanges(before, user), nil)
	message := tr(ctx, "user_reactivated", map[string]any{"name": user.Name})
	if status == domain.StatusInactive {
		message = tr(ctx, "user_deactivated", map[string]any{"name": user.Name})
	}
	return done(ctx, contractshttp.StatusOK, message, view.URL(), user)
}

// BulkUsers applies one action to the selected accounts.
func (c *AdminController) BulkUsers(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.update", view.URL())
	if denied != nil {
		return denied
	}
	input, err := requests.ParseBulk(ctx)
	if err != nil {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.choose_an_action_from_the_list", nil), corehttp.ResponseOptions{Redirect: view.URL(), Namespace: adminNamespace})
	}
	var changed int
	var message string
	switch input.Action {
	case requests.BulkAssignRole:
		changed, err = c.users.AssignRole(ctx, actorID, input.IDs, input.RoleID)
		if err == nil {
			role, roleErr := c.roles.Get(ctx, input.RoleID)
			name := tr(ctx, "the_role")
			if roleErr == nil {
				name = roleDisplayName(ctx, role.DisplayName, role.Name)
			}
			message = tr(ctx, "role_added", map[string]any{"name": name, "count": changed})
		}
	case requests.BulkActivate:
		changed, err = c.users.SetStatus(ctx, actorID, input.IDs, domain.StatusActive)
		message = tr(ctx, "accounts_reactivated", map[string]any{"count": changed})
	default:
		changed, err = c.users.SetStatus(ctx, actorID, input.IDs, domain.StatusInactive)
		message = tr(ctx, "accounts_deactivated", map[string]any{"count": changed})
	}
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	record(ctx, "user.bulk_changed", corecontracts.AuditSuccess, "user", 0, "", nil, map[string]string{"action": string(input.Action), "changed": strconv.Itoa(changed), "ids": joinIDs(input.IDs)})
	return done(ctx, contractshttp.StatusOK, message, view.URL(), map[string]any{"changed": changed})
}

// ExportUsers downloads the filtered directory as CSV.
func (c *AdminController) ExportUsers(ctx contractshttp.Context) contractshttp.Response {
	if denied := canRead(ctx, "access.users.view"); denied != nil {
		return denied
	}
	query, _ := readUserQuery(ctx)
	actorID, err := signedIn(ctx)
	if err != nil {
		return corehttp.UnauthorizedResponse(ctx)
	}
	register := accountRegister(ctx, actorID)
	var users []domain.User
	if register.Active() {
		query.Page = 1
		query.PerPage = usecases.ExportLimit
		page, err := c.registerUsers(ctx, query, actorID, register)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err)
		}
		if page.Total > int64(usecases.ExportLimit) {
			return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Errors: map[string]string{"file": corehttp.Text(ctx, "core.register_export_limit", nil)}})
		}
		users = page.Users
	} else {
		users, err = c.users.Export(ctx, query)
	}

	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: usersPath})
	}
	rows := [][]string{{tr(ctx, "name"), tr(ctx, "email"), tr(ctx, "status"), tr(ctx, "roles"), tr(ctx, "csv_last_sign_in"), tr(ctx, "csv_created")}}
	personCols, _ := accountRegisterFields(ctx, actorID, nil)
	for _, col := range personCols {
		rows[0] = append(rows[0], corehttp.Text(ctx, "core.register_"+col, nil))
	}
	selected := selectedIDs(ctx)
	fields := map[uint]map[string]string{}
	for start := 0; start < len(users); start += 100 {
		_, batch := accountRegisterFields(ctx, actorID, users[start:min(start+100, len(users))])
		for id, values := range batch {
			fields[id] = values
		}
	}
	for _, user := range users {
		if selected != nil && !selected[user.ID] {
			continue
		}
		var roles []string
		for _, role := range user.Roles {
			roles = append(roles, roleDisplayName(ctx, role.DisplayName, role.Name))
		}
		lastSignIn := ""
		if user.LastSignInAt != nil {
			lastSignIn = user.LastSignInAt.UTC().Format("2006-01-02 15:04")
		}
		line := []string{user.Name, user.Email, user.Status, strings.Join(roles, "; "), lastSignIn, user.CreatedAt.UTC().Format("2006-01-02 15:04")}
		for _, col := range personCols {
			line = append(line, fields[user.ID][col])
		}
		rows = append(rows, line)
	}
	// Recheck against this request's permission-trimmed schema. A stale or
	// forged column cannot restore a field removed by Directory privacy.
	keys := []string{"name", "email", "status", "roles", "last-active", "created"}
	for _, col := range personCols {
		keys = append(keys, "person-"+col)
	}
	if requested := ctx.Request().Query("columns"); requested != "" {
		rows = corehttp.ProjectCSVColumns(rows, keys, requested)
		if len(rows) == 0 {
			return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Errors: map[string]string{"file": corehttp.Text(ctx, "core.register_export_columns", nil)}})
		}
	}
	return corehttp.CSVResponse(ctx, "users", rows)
}

func (c *AdminController) DeleteUser(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, usersPath)
	actorID, denied := actor(ctx, "access.users.delete", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	before, _ := c.users.Get(ctx, id)
	if err := c.users.Delete(ctx, actorID, id); err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	label := ""
	if before != nil {
		label = before.Name
	}
	record(ctx, "user.deleted", corecontracts.AuditSuccess, "user", id, label, userChanges(before, &domain.User{}), nil)
	// The person record stays; it is no longer linked to the deleted account.
	unlinkPerson(ctx, id, actorID)
	return done(ctx, contractshttp.StatusOK, corehttp.Text(ctx, "access.the_account_was_deleted", nil), view.URL(), nil)
}

func userOld(input usecases.UserInput) map[string]any {
	roles := make([]string, 0, len(input.RoleIDs))
	for _, id := range input.RoleIDs {
		roles = append(roles, strconv.FormatUint(uint64(id), 10))
	}
	permissions := make([]string, 0, len(input.PermissionIDs))
	for _, id := range input.PermissionIDs {
		permissions = append(permissions, strconv.FormatUint(uint64(id), 10))
	}
	return map[string]any{"name": input.Name, "email": input.Email, "status": input.Status, "roles": roles, "permissions": permissions}
}

type moduleGroup struct {
	Module      string
	Permissions []domain.Permission
}

// groupPermissions arranges permissions by owning module for display.
func groupPermissions(ctx contractshttp.Context, permissions []domain.Permission) []moduleGroup {
	var groups []moduleGroup
	index := map[string]int{}
	for _, permission := range permissions {
		label := ModuleLabel(ctx, permission.Module)
		i, ok := index[label]
		if !ok {
			i = len(groups)
			index[label] = i
			groups = append(groups, moduleGroup{Module: label})
		}
		permission.Description = labels.PermissionDescription(ctx, permission.Name, permission.Module, permission.Description)
		groups[i].Permissions = append(groups[i].Permissions, permission)
	}
	return groups
}
