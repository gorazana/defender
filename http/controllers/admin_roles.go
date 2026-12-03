package controllers

import (
	corecontracts "github.com/gorazana/core/contracts"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	corelabels "github.com/gorazana/core/blocks/labels"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/access"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/usecases"
)

const (
	rolesPath       = "/admin/roles"
	permissionsPath = "/admin/permissions"
	memberPreview   = 12
)

type roleRow struct {
	ID          uint
	Name        string
	Slug        string
	Description string
	Users       int64
	Permissions int
	Modules     []string
	ViewURL     string
	Menu        map[string]any
}

var roleSorts = []struct{ key, label string }{{"name", "sort_name"}, {"members", "sort_most_members"}, {"permissions", "sort_most_permissions"}}

// roleFilters are the parsed role directory filters.
type roleFilters struct {
	search, order, usage, module, permission string
	page, perPage                            int
}

func readRoleFilters(ctx contractshttp.Context) (roleFilters, listView) {
	request := ctx.Request()
	f := roleFilters{search: strings.TrimSpace(request.Query("q")), order: request.Query("sort"), usage: request.Query("usage"), module: request.Query("module"), permission: strings.TrimSpace(request.Query("permission"))}
	if len(f.search) > 100 {
		f.search = f.search[:100]
	}
	if f.order != "members" && f.order != "permissions" {
		f.order = "name"
	}
	if f.usage != "used" && f.usage != "unused" {
		f.usage = ""
	}
	if len(f.permission) > 100 {
		f.permission = ""
	}
	f.page, f.perPage = readPaging(ctx)
	values := url.Values{"q": {f.search}, "usage": {f.usage}, "module": {f.module}, "permission": {f.permission}}
	if f.order != "name" {
		values.Set("sort", f.order)
	}
	if f.perPage != usecases.DefaultPerPage {
		values.Set("per_page", strconv.Itoa(f.perPage))
	}
	return f, newListView(rolesPath, values)
}

// filterRoles applies search, usage, module and permission filters, then sorts.
func filterRoles(ctx contractshttp.Context, all []contracts.RoleSummary, f roleFilters) []contracts.RoleSummary {
	needle := strings.ToLower(f.search)
	var roles []contracts.RoleSummary
	for _, role := range all {
		if needle != "" && !strings.Contains(strings.ToLower(role.Name+" "+roleDisplayName(ctx, role.DisplayName, role.Name)+" "+labels.RoleDescription(ctx, role.Name, role.Description)), needle) {
			continue
		}
		if (f.usage == "used" && role.Users == 0) || (f.usage == "unused" && role.Users > 0) {
			continue
		}
		if f.module != "" || f.permission != "" {
			matched := false
			for _, permission := range role.Permissions {
				matched = matched || ((f.module == "" || permission.Module == f.module) && (f.permission == "" || permission.Name == f.permission))
			}
			if !matched {
				continue
			}
		}
		roles = append(roles, role)
	}
	sort.SliceStable(roles, func(i, j int) bool {
		switch f.order {
		case "members":
			return roles[i].Users > roles[j].Users
		case "permissions":
			return len(roles[i].Permissions) > len(roles[j].Permissions)
		}
		return strings.ToLower(roleDisplayName(ctx, roles[i].DisplayName, roles[i].Name)) < strings.ToLower(roleDisplayName(ctx, roles[j].DisplayName, roles[j].Name))
	})
	return roles
}

// buildRolesPage fills the role directory behind every Roles page, including drawers.
func (c *AdminController) buildRolesPage(ctx contractshttp.Context, actorID uint, drawer *props.RoleDrawer) (props.RolesPage, listView, []contracts.RoleSummary, error) {
	f, view := readRoleFilters(ctx)
	all, err := c.roles.List(ctx)
	if err != nil {
		return props.RolesPage{}, view, nil, err
	}
	gate := facades.Gate(ctx)
	canCreate, canUpdate, canDelete := gate.Allows("access.roles.create", nil), gate.Allows("access.roles.update", nil), gate.Allows("access.roles.delete", nil)
	manageable := map[uint]bool{}
	held := map[uint]bool{}
	if canUpdate || canDelete {
		grantable, err := c.roles.Grantable(ctx, actorID)
		if err != nil {
			return props.RolesPage{}, view, nil, err
		}
		for _, role := range grantable.Roles {
			manageable[role.ID] = role.Allowed
		}
		actor, err := c.users.Get(ctx, actorID)
		if err != nil {
			return props.RolesPage{}, view, nil, err
		}
		for _, role := range actor.Roles {
			held[role.ID] = true
		}
	}
	modules := map[string]bool{}
	for _, role := range all {
		for _, permission := range role.Permissions {
			modules[permission.Module] = true
		}
	}
	if f.module != "" && !modules[f.module] {
		f.module = ""
		view.values.Del("module")
	}
	filtered := filterRoles(ctx, all, f)
	shown, page := pageOf(filtered, f.page, f.perPage)
	if page > 1 {
		view.values.Set("page", strconv.Itoa(page))
	}
	rows := make([]props.RoleRowView, 0, len(shown))
	for _, role := range shown {
		name := roleDisplayName(ctx, role.DisplayName, role.Name)
		var modLabels []string
		seen := map[string]bool{}
		for _, permission := range role.Permissions {
			if label := ModuleLabel(ctx, permission.Module); !seen[label] {
				seen[label] = true
				modLabels = append(modLabels, label)
			}
		}
		base := idPath(rolesPath+"/", role.ID, "")
		viewURL := view.At(base)
		items := []props.UserActionItem{
			{Label: corehttp.Text(ctx, "access.view", nil), Glyph: "view", HRef: viewURL},
			{Label: corehttp.Text(ctx, "access.members", nil), Glyph: "people", HRef: usersPath + "?role=" + strconv.FormatUint(uint64(role.ID), 10)},
		}
		if canUpdate && manageable[role.ID] {
			items = append(items,
				props.UserActionItem{Label: corehttp.Text(ctx, "access.edit", nil), Glyph: "edit", HRef: view.At(base + "/edit")},
				props.UserActionItem{Label: corehttp.Text(ctx, "access.manage_permissions", nil), Glyph: "key", HRef: view.At(base+"/edit") + "#access"},
			)
		}
		if canDelete && manageable[role.ID] && !held[role.ID] {
			items = append(items, props.UserActionItem{
				Separator:    true,
				Label:        corehttp.Text(ctx, "access.delete", nil),
				Glyph:        "delete",
				Intent:       "danger",
				Action:       base + "/delete",
				Fields:       map[string]string{"return": view.URL()},
				Confirm:      tr(ctx, "confirm_delete_role", map[string]any{"name": name, "count": role.Users}),
				ConfirmLabel: corehttp.Text(ctx, "access.delete_role", nil),
			})
		}
		rows = append(rows, props.RoleRowView{
			ID:          role.ID,
			Key:         idValue(role.ID),
			Name:        name,
			Slug:        role.Name,
			Description: labels.RoleDescription(ctx, role.Name, role.Description),
			Users:       role.Users,
			Permissions: len(role.Permissions),
			Modules:     modLabels,
			ViewURL:     viewURL,
			Menu:        items,
		})
	}

	usageOptions := []props.FilterOptionView{
		{Value: "", Label: corehttp.Text(ctx, "access.all_roles", nil), Selected: f.usage == ""},
		{Value: "used", Label: corehttp.Text(ctx, "access.in_use", nil), Selected: f.usage == "used"},
		{Value: "unused", Label: corehttp.Text(ctx, "access.unused", nil), Selected: f.usage == "unused"},
	}
	moduleOptions := []props.FilterOptionView{
		{Value: "", Label: corehttp.Text(ctx, "access.all_modules", nil), Selected: f.module == ""},
	}
	moduleKeys := make([]string, 0, len(modules))
	for key := range modules {
		moduleKeys = append(moduleKeys, key)
	}
	sort.Strings(moduleKeys)
	for _, key := range moduleKeys {
		moduleOptions = append(moduleOptions, props.FilterOptionView{
			Value: key, Label: ModuleLabel(ctx, key), Selected: key == f.module,
		})
	}
	var chips []props.FilterChipView
	if f.usage != "" {
		chips = append(chips, props.FilterChipView{Label: map[string]string{"used": corehttp.Text(ctx, "access.in_use", nil), "unused": corehttp.Text(ctx, "access.unused", nil)}[f.usage], HRef: view.Without("usage")})
	}
	if f.module != "" {
		chips = append(chips, props.FilterChipView{Label: tr(ctx, "chip_module", map[string]any{"module": ModuleLabel(ctx, f.module)}), HRef: view.Without("module")})
	}
	if f.permission != "" {
		chips = append(chips, props.FilterChipView{Label: tr(ctx, "chip_grants", map[string]any{"permission": f.permission}), HRef: view.Without("permission")})
	}
	sortOptions := make([]props.SortOptionView, 0, len(roleSorts))
	sortLabel := ""
	for _, candidate := range roleSorts {
		sortOptions = append(sortOptions, props.SortOptionView{
			Value: candidate.key, Label: tr(ctx, candidate.label), Selected: candidate.key == f.order,
		})
		if candidate.key == f.order {
			sortLabel = tr(ctx, candidate.label)
		}
	}
	exportValues := url.Values{}
	for _, key := range []string{"q", "usage", "module", "permission", "sort"} {
		if value := view.values.Get(key); value != "" {
			exportValues.Set(key, value)
		}
	}
	paginationView := corehttp.Pagination(rolesPath, view.values, page, f.perPage, int64(len(filtered)), usecases.PerPageOptions...)
	paginationView.Noun = "roles"

	assigned := 0
	for _, role := range all {
		if role.Users > 0 {
			assigned++
		}
	}

	filterMenu := props.FilterMenuView{
		Label: corehttp.Text(ctx, "access.filters", nil),
		Glyph: "filter",
		Form:  "roles-query",
		Count: len(chips),
		Clear: newListView(rolesPath, url.Values{"q": {f.search}}).URL(),
		Groups: []props.FilterGroupView{
			{Legend: corehttp.Text(ctx, "access.usage", nil), Name: "usage", Options: usageOptions},
			{Legend: corehttp.Text(ctx, "access.grants_access_to", nil), Name: "module", Options: moduleOptions},
		},
	}
	sortMenu := props.SortMenuView{
		Label:   corehttp.Text(ctx, "access.sort", nil),
		Glyph:   "sort",
		Form:    "roles-query",
		Current: sortLabel,
		Active:  f.order != "name",
		Groups: []props.SortGroupView{
			{Legend: corehttp.Text(ctx, "access.sort_by", nil), Name: "sort", Options: sortOptions},
		},
	}
	columns := []props.RoleColumnView{
		{Key: "description", Label: corehttp.Text(ctx, "access.description", nil)},
		{Key: "modules", Label: corehttp.Text(ctx, "access.modules", nil)},
		{Key: "members", Label: corehttp.Text(ctx, "access.members", nil)},
		{Key: "permissions", Label: corehttp.Text(ctx, "access.permissions", nil)},
	}

	pageModel := props.RolesPage{
		Rows:        rows,
		Total:       len(all),
		Shown:       len(filtered),
		Assigned:    assigned,
		Query:       props.RoleQueryView{Search: f.search, Usage: f.usage, Module: f.module, Permission: f.permission, Sort: f.order},
		Can:         props.RoleAbilities{Create: canCreate, Update: canUpdate, Delete: canDelete, Bulk: canDelete},
		FilterMenu:  filterMenu,
		SortMenu:    sortMenu,
		FilterChips: chips,
		Columns:     columns,
		ExportURL:   newListView(rolesPath+"/export", exportValues).URL(),
		Pagination:  paginationView,
		CreateURL:   view.At(rolesPath + "/create"),
		ListURL:     view.URL(),
		CloseURL:    view.URL(),
		Drawer:      drawer,
	}

	return pageModel, view, filtered, nil
}

// ExportRoles downloads the filtered role directory as CSV.
func (c *AdminController) ExportRoles(ctx contractshttp.Context) contractshttp.Response {
	if denied := canRead(ctx, "access.roles.view"); denied != nil {
		return denied
	}
	f, _ := readRoleFilters(ctx)
	all, err := c.roles.List(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: rolesPath})
	}
	rows := [][]string{{tr(ctx, "title"), tr(ctx, "machine_name"), tr(ctx, "description"), tr(ctx, "members"), tr(ctx, "permissions")}}
	selected := selectedIDs(ctx)
	for _, role := range filterRoles(ctx, all, f) {
		if selected != nil && !selected[role.ID] {
			continue
		}
		names := make([]string, 0, len(role.Permissions))
		for _, permission := range role.Permissions {
			names = append(names, permission.Name)
		}
		rows = append(rows, []string{roleDisplayName(ctx, role.DisplayName, role.Name), role.Name, labels.RoleDescription(ctx, role.Name, role.Description), strconv.FormatInt(role.Users, 10), strings.Join(names, "; ")})
	}
	return corehttp.CSVResponse(ctx, "roles", rows)
}

func (c *AdminController) rolesPageResponse(ctx contractshttp.Context, frame *corehttp.Frame, roles []contracts.RoleSummary, page props.RolesPage) contractshttp.Response {
	return corehttp.SuccessResponse(ctx, map[string]any{"data": roles}, corehttp.ResponseOptions{
		Component: "access/admin/Roles",
		Props:     page,
		Frame:     frame,
		Form:      adminNamespace,
	})
}

func (c *AdminController) Roles(ctx contractshttp.Context) contractshttp.Response {
	frame, shell, denied := c.open(ctx, "access.roles.view", tr(ctx, "roles"), "roles")
	if denied != nil {
		return denied
	}
	pageModel, _, roles, err := c.buildRolesPage(ctx, shell.Actor.ID, nil)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	return c.rolesPageResponse(ctx, frame, roles, pageModel)
}

func (c *AdminController) ShowRole(ctx contractshttp.Context) contractshttp.Response {
	frame, shell, denied := c.open(ctx, "access.roles.view", tr(ctx, "role"), "roles")
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, rolesPath, rolesPath, nil)
	}
	role, err := c.roles.Get(ctx, id)
	if err != nil {
		return failure(ctx, err, rolesPath, rolesPath, nil)
	}
	members, total, err := c.roles.Members(ctx, id, memberPreview)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: rolesPath})
	}
	manageable, err := c.roles.CanManage(ctx, shell.Actor.ID, role)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: rolesPath})
	}
	gate := facades.Gate(ctx)
	name := roleDisplayName(ctx, role.DisplayName, role.Name)
	frame.AddCrumb(name, "")

	eg := groupPermissions(ctx, role.Permissions)
	var groupedViews []props.PermissionGroupView
	for _, g := range eg {
		gv := props.PermissionGroupView{Key: g.Module, Module: g.Module}
		for _, p := range g.Permissions {
			gv.Permissions = append(gv.Permissions, props.PermissionItemView{
				ID:          p.ID,
				Value:       idValue(p.ID),
				Name:        p.Name,
				Description: p.Description,
			})
		}
		groupedViews = append(groupedViews, gv)
	}

	var memberViews []props.RoleMemberView
	for _, m := range members {
		memberViews = append(memberViews, props.RoleMemberView{
			ID:      m.ID,
			Name:    m.Name,
			Email:   m.Email,
			ViewURL: idPath(usersPath+"/", m.ID, ""),
		})
	}

	_, view := readRoleFilters(ctx)
	drawer := &props.RoleDrawer{
		Kind:     "view",
		Title:    name,
		Subtitle: labels.RoleDescription(ctx, role.Name, role.Description),
		CloseURL: view.URL(),
		Role: &props.RoleViewData{
			ID:              role.ID,
			Name:            name,
			Slug:            role.Name,
			Description:     labels.RoleDescription(ctx, role.Name, role.Description),
			MemberTotal:     total,
			PermissionTotal: len(role.Permissions),
			UpdatedAt:       role.UpdatedAt.Format(time.RFC3339),
			Members:         memberViews,
			MoreMembers:     total > int64(len(members)),
			MembersLink:     usersPath + "?role=" + strconv.FormatUint(uint64(role.ID), 10),
			Manageable:      manageable,
			CanEdit:         manageable && gate.Allows("access.roles.update", nil),
			CanDelete:       manageable && gate.Allows("access.roles.delete", nil),
			EditURL:         view.At(idPath(rolesPath+"/", id, "/edit")),
			DeleteAction:    idPath(rolesPath+"/", id, "/delete"),
			Grouped:         groupedViews,
		},
	}

	pageModel, _, roles, err := c.buildRolesPage(ctx, shell.Actor.ID, drawer)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	frame.Title = name + " · " + tr(ctx, "roles") + " · " + tr(ctx, "app_name")
	return c.rolesPageResponse(ctx, frame, roles, pageModel)
}

func (c *AdminController) CreateRole(ctx contractshttp.Context) contractshttp.Response {
	frame, shell, denied := c.open(ctx, "access.roles.create", tr(ctx, "new_role"), "roles")
	if denied != nil {
		return denied
	}
	frame.AddCrumb(corehttp.Text(ctx, "access.new_role", nil), "")
	return c.roleForm(ctx, frame, shell.Actor.ID, nil)
}

func (c *AdminController) EditRole(ctx contractshttp.Context) contractshttp.Response {
	frame, shell, denied := c.open(ctx, "access.roles.update", tr(ctx, "edit_role"), "roles")
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, rolesPath, rolesPath, nil)
	}
	role, err := c.roles.Get(ctx, id)
	if err != nil {
		return failure(ctx, err, rolesPath, rolesPath, nil)
	}
	if manageable, err := c.roles.CanManage(ctx, shell.Actor.ID, role); err != nil || !manageable {
		if err == nil {
			err = usecases.ErrProtectedAccess
		}
		return failure(ctx, err, idPath(rolesPath+"/", id, ""), rolesPath, nil)
	}
	name := roleDisplayName(ctx, role.DisplayName, role.Name)
	frame.AddCrumb(name, idPath(rolesPath+"/", id, ""))
	frame.AddCrumb(corehttp.Text(ctx, "access.edit", nil), "")
	return c.roleForm(ctx, frame, shell.Actor.ID, role)
}

func (c *AdminController) roleForm(ctx contractshttp.Context, frame *corehttp.Frame, actorID uint, role *domain.Role) contractshttp.Response {
	_, view := readRoleFilters(ctx)
	grantable, err := c.roles.Grantable(ctx, actorID)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
	}
	old := oldInput(ctx)
	var name, display, description string
	var permissionIDs []uint
	permissionValues := []string{}
	if role != nil {
		name, display, description = role.Name, role.DisplayName, role.Description
		for _, permission := range role.Permissions {
			permissionIDs = append(permissionIDs, permission.ID)
			permissionValues = append(permissionValues, idValue(permission.ID))
		}
	}
	// A preset is a starting point, never an authority bypass. Offer it only
	// when the current actor may grant every permission it would select.
	var presetOptions []props.RolePresetView
	if role == nil {
		registry, err := module.Of(facades.App())
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
		}
		if err := registry.Err(); err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
		}
		registered, err := access.Presets(registry)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: view.URL()})
		}
		grantableIDs := map[string]string{}
		for _, candidate := range grantable.Permissions {
			if candidate.Allowed {
				grantableIDs[candidate.Name] = idValue(candidate.ID)
			}
		}
		for _, candidate := range registered {
			ids := make([]string, 0, len(candidate.Permissions))
			for _, code := range candidate.Permissions {
				id, ok := grantableIDs[code]
				if !ok {
					ids = nil
					break
				}
				ids = append(ids, id)
			}
			if len(ids) > 0 {
				presetOptions = append(presetOptions, props.RolePresetView{
					Key: candidate.Key, Label: rolePresetTitle(ctx, candidate.Key), PermissionValues: ids,
				})
			}
		}
	}
	_, permGroups := accessOptions(ctx, grantable, nil, selection(old, "permissions", permissionIDs))
	var groupViews []props.PermissionGroupView
	for _, g := range permGroups {
		gv := props.PermissionGroupView{Key: g.Key, Module: g.Module, Selected: g.Selected}
		for _, p := range g.Permissions {
			gv.Permissions = append(gv.Permissions, props.PermissionItemView{
				ID:          p.ID,
				Value:       idValue(p.ID),
				Name:        p.Name,
				Description: p.Description,
				Checked:     p.Checked,
				Disabled:    p.Disabled,
			})
		}
		groupViews = append(groupViews, gv)
	}

	creating := role == nil
	action := rolesPath
	title := tr(ctx, "new_role")
	subtitle := tr(ctx, "new_role_subtitle")
	if !creating {
		action = idPath(rolesPath+"/", role.ID, "")
		title = tr(ctx, "edit_role")
		subtitle = tr(ctx, "edit_role_subtitle")
	}
	form := &props.RoleFormData{
		Name:             oldValue(old, "name", name),
		DisplayName:      oldValue(old, "display_name", display),
		Description:      oldValue(old, "description", description),
		Permissions:      permissionIDs,
		PermissionValues: permissionValues,
	}
	roleFormDisplayLabels(ctx, role, form)
	drawer := &props.RoleDrawer{
		Kind:             "form",
		Title:            title,
		Subtitle:         subtitle,
		CloseURL:         view.URL(),
		ReturnURL:        view.URL(),
		Action:           action,
		Creating:         creating,
		Form:             form,
		PermissionGroups: groupViews,
		Presets:          presetOptions,
	}

	pageModel, _, roles, err := c.buildRolesPage(ctx, actorID, drawer)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	if role != nil {
		frame.Title = tr(ctx, "edit_named", map[string]any{"name": roleDisplayName(ctx, role.DisplayName, role.Name)}) + " · " + tr(ctx, "roles") + " · " + tr(ctx, "app_name")
	} else {
		frame.Title = tr(ctx, "new_role") + " · " + tr(ctx, "roles") + " · " + tr(ctx, "app_name")
	}
	return c.rolesPageResponse(ctx, frame, roles, pageModel)
}

func roleFormDisplayLabels(ctx contractshttp.Context, role *domain.Role, form *props.RoleFormData) {
	if role == nil {
		return
	}
	// Validation flashes every field, including untouched defaults. Keep
	// labels when the effective value still equals the stored default; the
	// drawer's per-field edit state keeps explicit edits literal on refresh.
	if form.DisplayName == role.DisplayName {
		if label := labels.RoleName(ctx, role.Name, role.DisplayName); label != role.DisplayName {
			form.DisplayNameLabel = label
		}
	}
	if form.Description == role.Description {
		if label := labels.RoleDescription(ctx, role.Name, role.Description); label != role.Description {
			form.DescriptionLabel = label
		}
	}
}

func (c *AdminController) StoreRole(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, rolesPath)
	actorID, denied := actor(ctx, "access.roles.create", view.URL())
	if denied != nil {
		return denied
	}
	form := view.At(rolesPath + "/create")
	input, err := requests.ParseRole(ctx, true)
	if err != nil {
		return failure(ctx, err, form, view.URL(), nil)
	}
	role, err := c.roles.Create(ctx, actorID, input)
	if err != nil {
		return failure(ctx, err, form, view.URL(), roleOld(input))
	}
	record(ctx, "role.created", corecontracts.AuditSuccess, "role", role.ID, displayName(role.DisplayName, role.Name), roleChanges(nil, role), nil)
	return done(ctx, contractshttp.StatusCreated, tr(ctx, "role_created", map[string]any{"name": roleDisplayName(ctx, role.DisplayName, role.Name)}), view.URL(), role)
}

func (c *AdminController) UpdateRole(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, rolesPath)
	actorID, denied := actor(ctx, "access.roles.update", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	form := view.At(idPath(rolesPath+"/", id, "/edit"))
	input, err := requests.ParseRole(ctx, false)
	if err != nil {
		return failure(ctx, err, form, view.URL(), nil)
	}
	before, _ := c.roles.Get(ctx, id)
	role, err := c.roles.Update(ctx, actorID, id, input)
	if err != nil {
		return failure(ctx, err, form, view.URL(), roleOld(input))
	}
	record(ctx, "role.updated", corecontracts.AuditSuccess, "role", role.ID, displayName(role.DisplayName, role.Name), roleChanges(before, role), nil)
	return done(ctx, contractshttp.StatusOK, tr(ctx, "changes_saved", map[string]any{"name": roleDisplayName(ctx, role.DisplayName, role.Name)}), view.URL(), role)
}

func (c *AdminController) DeleteRole(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, rolesPath)
	actorID, denied := actor(ctx, "access.roles.delete", view.URL())
	if denied != nil {
		return denied
	}
	id, err := requests.RouteID(ctx, "id")
	if err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	before, _ := c.roles.Get(ctx, id)
	if err := c.roles.Delete(ctx, actorID, id); err != nil {
		return failure(ctx, err, view.URL(), view.URL(), nil)
	}
	label := ""
	if before != nil {
		label = displayName(before.DisplayName, before.Name)
	}
	record(ctx, "role.deleted", corecontracts.AuditSuccess, "role", id, label, roleChanges(before, &domain.Role{}), nil)
	return done(ctx, contractshttp.StatusOK, corehttp.Text(ctx, "access.the_role_was_deleted", nil), view.URL(), nil)
}

type permissionRow struct {
	ID          uint
	Name        string
	Description string
	Module      string
	ModuleKey   string
	Roles       []string
	DirectUsers int64
	Menu        map[string]any
}

var permissionSorts = []struct{ key, label string }{{"module", "sort_module"}, {"name", "sort_name"}, {"roles", "sort_most_roles"}, {"direct", "sort_most_direct"}}

// permissionRows filters and sorts the catalogue for the page and export.
func permissionRows(ctx contractshttp.Context, permissions []contracts.PermissionSummary, search, module, usage, order string) []permissionRow {
	needle := strings.ToLower(search)
	var rows []permissionRow
	for _, permission := range permissions {
		if module != "" && permission.Module != module {
			continue
		}
		description := labels.PermissionDescription(ctx, permission.Name, permission.Module, permission.Description)
		if needle != "" && !strings.Contains(strings.ToLower(permission.Name+" "+description), needle) {
			continue
		}
		unused := len(permission.Roles) == 0 && permission.DirectUsers == 0
		if (usage == "granted" && unused) || (usage == "unused" && !unused) {
			continue
		}
		row := permissionRow{ID: permission.ID, Name: permission.Name, Description: description, Module: ModuleLabel(ctx, permission.Module), ModuleKey: permission.Module, DirectUsers: permission.DirectUsers, Roles: []string{}}
		for _, role := range permission.Roles {
			row.Roles = append(row.Roles, roleDisplayName(ctx, role.DisplayName, role.Name))
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		switch order {
		case "name":
			return rows[i].Name < rows[j].Name
		case "roles":
			return len(rows[i].Roles) > len(rows[j].Roles)
		case "direct":
			return rows[i].DirectUsers > rows[j].DirectUsers
		}
		if rows[i].Module != rows[j].Module {
			return rows[i].Module < rows[j].Module
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func readPermissionFilters(ctx contractshttp.Context) (search, module, usage, order string) {
	request := ctx.Request()
	search, module, usage, order = strings.TrimSpace(request.Query("q")), request.Query("module"), request.Query("usage"), request.Query("sort")
	if len(search) > 100 {
		search = search[:100]
	}
	if usage != "granted" && usage != "unused" {
		usage = ""
	}
	if order != "name" && order != "roles" && order != "direct" {
		order = "module"
	}
	return
}

// BulkRoles deletes the selected roles. Each is checked like a single delete:
// it must be within the actor's authority and not a role the actor holds.
func (c *AdminController) BulkRoles(ctx contractshttp.Context) contractshttp.Response {
	view := returnedView(ctx, rolesPath)
	actorID, denied := actor(ctx, "access.roles.delete", view.URL())
	if denied != nil {
		return denied
	}
	ids, _, err := requests.IDs(ctx, "ids")
	if err != nil || ctx.Request().Input("action") != "delete" {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.choose_an_action_from_the_list", nil), corehttp.ResponseOptions{Redirect: view.URL(), Namespace: adminNamespace})
	}
	if len(ids) == 0 {
		return failure(ctx, usecases.ErrNoSelection, view.URL(), view.URL(), nil)
	}
	deleted := 0
	for _, id := range ids {
		if err := c.roles.Delete(ctx, actorID, id); err != nil {
			if deleted > 0 {
				corehttp.FlashStatus(ctx, tr(ctx, "roles_deleted_partly", map[string]any{"count": deleted}))
			}
			return failure(ctx, err, view.URL(), view.URL(), nil)
		}
		deleted++
	}
	record(ctx, "role.bulk_deleted", corecontracts.AuditSuccess, "role", 0, "", nil, map[string]string{"deleted": strconv.Itoa(deleted), "ids": joinIDs(ids)})
	return done(ctx, contractshttp.StatusOK, tr(ctx, "roles_deleted", map[string]any{"count": deleted}), view.URL(), map[string]any{"deleted": deleted})
}

// Permissions lists the code-declared catalogue with search, filters and sort.
func (c *AdminController) Permissions(ctx contractshttp.Context) contractshttp.Response {
	frame, _, denied := c.open(ctx, "access.permissions.view", tr(ctx, "permissions"), "permissions")
	if denied != nil {
		return denied
	}
	permissions, err := c.permissions.List(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/dashboard"})
	}
	search, module, usage, order := readPermissionFilters(ctx)
	moduleOptions := []props.FilterOptionView{{Value: "", Label: corehttp.Text(ctx, "access.all_modules", nil), Selected: module == ""}}
	seen := map[string]bool{}
	for _, permission := range permissions {
		if !seen[permission.Module] {
			seen[permission.Module] = true
			moduleOptions = append(moduleOptions, props.FilterOptionView{Value: permission.Module, Label: ModuleLabel(ctx, permission.Module), Selected: permission.Module == module})
		}
	}
	if !seen[module] {
		module = ""
	}
	page, perPage := readPaging(ctx)
	values := url.Values{"q": {search}, "module": {module}, "usage": {usage}}
	if order != "module" {
		values.Set("sort", order)
	}
	if perPage != usecases.DefaultPerPage {
		values.Set("per_page", strconv.Itoa(perPage))
	}
	view := newListView(permissionsPath, values)
	filtered := permissionRows(ctx, permissions, search, module, usage, order)
	rows, page := pageOf(filtered, page, perPage)
	canRoles := facades.Gate(ctx).Allows("access.roles.view", nil)
	rowViews := make([]props.PermissionRowView, 0, len(rows))
	for _, row := range rows {
		items := make([]props.UserActionItem, 0, 2)
		if canRoles {
			items = append(items, props.UserActionItem{Label: corehttp.Text(ctx, "access.roles_with_this_permission", nil), Glyph: "roles", HRef: rolesPath + "?" + url.Values{"permission": {row.Name}}.Encode()})
		}
		items = append(items, props.UserActionItem{Label: tr(ctx, "show_only", map[string]any{"module": row.Module}), Glyph: "filter", HRef: view.With("module", row.ModuleKey)})
		rowViews = append(rowViews, props.PermissionRowView{ID: row.ID, Key: idValue(row.ID), Name: row.Name, Description: row.Description, Module: row.Module, Roles: row.Roles, DirectUsers: row.DirectUsers, Menu: items})
	}
	if page > 1 {
		view.values.Set("page", strconv.Itoa(page))
	}
	chips := []props.FilterChipView{}
	if module != "" {
		chips = append(chips, props.FilterChipView{Label: tr(ctx, "chip_module", map[string]any{"module": ModuleLabel(ctx, module)}), HRef: view.Without("module")})
	}
	if usage != "" {
		chips = append(chips, props.FilterChipView{Label: map[string]string{"granted": corehttp.Text(ctx, "access.granted", nil), "unused": corehttp.Text(ctx, "access.not_granted", nil)}[usage], HRef: view.Without("usage")})
	}
	sortOptions := make([]props.SortOptionView, 0, len(permissionSorts))
	sortLabel := ""
	for _, candidate := range permissionSorts {
		sortOptions = append(sortOptions, props.SortOptionView{Value: candidate.key, Label: tr(ctx, candidate.label), Selected: candidate.key == order})
		if candidate.key == order {
			sortLabel = tr(ctx, candidate.label)
		}
	}
	exportValues := url.Values{}
	for _, key := range []string{"q", "module", "usage", "sort"} {
		if value := view.values.Get(key); value != "" {
			exportValues.Set(key, value)
		}
	}
	pagination := corehttp.Pagination(permissionsPath, view.values, page, perPage, int64(len(filtered)), usecases.PerPageOptions...)
	pagination.Noun = "permissions"
	pageProps := props.PermissionsPage{
		Rows: rowViews, Total: len(permissions), Shown: len(filtered),
		Query:       props.PermissionQueryView{Search: search, Module: module, Usage: usage, Sort: order, PerPage: perPage},
		FilterChips: chips,
		FilterMenu: props.FilterMenuView{Label: corehttp.Text(ctx, "access.filters", nil), Glyph: "filter", Form: "permissions-query", Count: len(chips), Clear: newListView(permissionsPath, url.Values{"q": {search}}).URL(), Groups: []props.FilterGroupView{
			{Legend: corehttp.Text(ctx, "access.module", nil), Name: "module", Options: moduleOptions},
			{Legend: corehttp.Text(ctx, "access.usage", nil), Name: "usage", Options: []props.FilterOptionView{{Value: "", Label: corehttp.Text(ctx, "access.all_permissions", nil), Selected: usage == ""}, {Value: "granted", Label: corehttp.Text(ctx, "access.granted_to_someone", nil), Selected: usage == "granted"}, {Value: "unused", Label: corehttp.Text(ctx, "access.not_granted", nil), Selected: usage == "unused"}}},
		}},
		SortMenu:  props.SortMenuView{Label: corehttp.Text(ctx, "access.sort", nil), Glyph: "sort", Form: "permissions-query", Current: sortLabel, Active: order != "module", Groups: []props.SortGroupView{{Legend: corehttp.Text(ctx, "access.sort_by", nil), Name: "sort", Options: sortOptions}}},
		Columns:   []props.PermissionColumnView{{Key: "name", Label: corehttp.Text(ctx, "access.permission", nil), SortURL: view.With("sort", "name")}, {Key: "module", Label: corehttp.Text(ctx, "access.module", nil), SortURL: view.With("sort", "module")}, {Key: "roles", Label: corehttp.Text(ctx, "access.granted_by_roles", nil), SortURL: view.With("sort", "roles")}, {Key: "direct", Label: corehttp.Text(ctx, "access.direct_grants", nil), SortURL: view.With("sort", "direct")}},
		ExportURL: newListView(permissionsPath+"/export", exportValues).URL(), ListURL: view.URL(), Pagination: pagination,
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"data": permissions}, corehttp.ResponseOptions{Component: "access/admin/Permissions", Props: pageProps, Frame: frame, Form: adminNamespace})
}

func (c *AdminController) ExportPermissions(ctx contractshttp.Context) contractshttp.Response {
	if denied := canRead(ctx, "access.permissions.view"); denied != nil {
		return denied
	}
	permissions, err := c.permissions.List(ctx)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: permissionsPath})
	}
	search, module, usage, order := readPermissionFilters(ctx)
	rows := [][]string{{tr(ctx, "permission"), tr(ctx, "description"), tr(ctx, "module"), tr(ctx, "granted_by_roles"), tr(ctx, "direct_grants")}}
	selected := selectedIDs(ctx)
	for _, row := range permissionRows(ctx, permissions, search, module, usage, order) {
		if selected != nil && !selected[row.ID] {
			continue
		}
		rows = append(rows, []string{row.Name, row.Description, row.Module, strings.Join(row.Roles, "; "), strconv.FormatInt(row.DirectUsers, 10)})
	}
	return corehttp.CSVResponse(ctx, "permissions", rows)
}

func roleOld(input usecases.RoleInput) map[string]any {
	permissions := make([]string, 0, len(input.PermissionIDs))
	for _, id := range input.PermissionIDs {
		permissions = append(permissions, strconv.FormatUint(uint64(id), 10))
	}
	return map[string]any{"name": input.Name, "display_name": input.DisplayName, "description": input.Description, "permissions": permissions}
}

// rolePresetTitle uses the product's profile labels, which starter:init stores
// as defaults. The organisation cannot change these unless the product
// explicitly permits label editing. With no profile, use the neutral
// translated title.
func rolePresetTitle(ctx contractshttp.Context, key string) string {
	fallback := tr(ctx, "role_preset_"+key)
	labelKey := "access.labels.role_" + key
	value, ok := corehttp.Labels(ctx, labelKey)[labelKey]
	if !ok || value.One == "" || value.One == corelabels.Humanise("role_"+key).One {
		return fallback
	}
	return value.One
}
