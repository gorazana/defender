package controllers

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"

	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/usecases"
)

const adminNamespace = "admin"

// AdminController coordinates the users, roles and permissions workspaces.
type AdminController struct {
	users       *usecases.ManageUsers
	roles       *usecases.ManageRoles
	permissions *usecases.PermissionCatalogue
	recovery    *usecases.Recovery
	twoFactor   *usecases.TwoFactor
}

func NewAdminController(users *usecases.ManageUsers, roles *usecases.ManageRoles, permissions *usecases.PermissionCatalogue, recovery *usecases.Recovery, twoFactor *usecases.TwoFactor) *AdminController {
	return &AdminController{users: users, roles: roles, permissions: permissions, recovery: recovery, twoFactor: twoFactor}
}

// open builds a page in the Access workspace, or returns the response that
// must be sent instead (sign-in redirect or permission denial). section selects
// the sidebar entry: users, roles or permissions.
func (c *AdminController) open(ctx contractshttp.Context, ability, title, section string) (*corehttp.Frame, *corehttp.WorkspaceShell, contractshttp.Response) {
	frame, err := corehttp.WorkspacePage(ctx, corehttp.WorkspacePageOptions{
		Title:       title + " · " + tr(ctx, "app_name"),
		Active:      WorkspaceKey,
		Section:     section,
		RecordVisit: ctx.Request().Method() == "GET",
	})
	if err != nil {
		return nil, nil, corehttp.WorkspaceFailure(ctx, err)
	}
	if !facades.Gate(ctx).Allows(ability, nil) {
		frame.Title = tr(ctx, "access_unavailable")
		status := props.AccessDeniedPage{Status: props.AccessDeniedContent{Kicker: corehttp.Text(ctx, "access.access_unavailable", nil), Heading: corehttp.Text(ctx, "access.this_workspace_needs_permission", nil), Body: corehttp.Text(ctx, "access.your_account_hasnt_been_granted_access", nil)}}
		return nil, nil, corehttp.ForbiddenResponse(ctx, corehttp.ResponseOptions{Component: "core/workspace/Status", Props: status, Frame: frame})
	}
	form := corehttp.PullForm(ctx, adminNamespace)
	frame.Form = &form
	return frame, frame.Shell, nil
}

// WorkspaceKey is the Access workspace's launcher key.
const WorkspaceKey = "access"

// readPaging reads ?page and ?per_page with the directory's page sizes.
func readPaging(ctx contractshttp.Context) (int, int) {
	perPage, _ := strconv.Atoi(ctx.Request().Query("per_page"))
	if !slices.Contains(usecases.PerPageOptions, perPage) {
		perPage = usecases.DefaultPerPage
	}
	return corehttp.PageNumber(ctx), perPage
}

// pageOf returns one page of an in-memory list and the page actually shown.
func pageOf[T any](items []T, page, perPage int) ([]T, int) {
	pages := max(1, (len(items)+perPage-1)/perPage)
	page = min(max(page, 1), pages)
	start := (page - 1) * perPage
	return items[start:min(start+perPage, len(items))], page
}

// selectedIDs reads ?ids=1,2,3 from an "Export selected" link; nil means all.
func selectedIDs(ctx contractshttp.Context) map[uint]bool {
	raw := strings.TrimSpace(ctx.Request().Query("ids"))
	if raw == "" {
		return nil
	}
	ids := map[uint]bool{}
	for _, part := range strings.Split(raw, ",") {
		if id, err := strconv.ParseUint(strings.TrimSpace(part), 10, strconv.IntSize); err == nil && id > 0 && len(ids) < 5000 {
			ids[uint(id)] = true
		}
	}
	return ids
}

// canRead authorizes a read-only download outside the page shell.
func canRead(ctx contractshttp.Context, ability string) contractshttp.Response {
	if _, err := signedIn(ctx); err != nil {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if !facades.Gate(ctx).Allows(ability, nil) {
		return corehttp.ForbiddenResponse(ctx)
	}
	return nil
}

// listView remembers a list's query string, so drawers, redirects and filter
// links return to the same filtered, sorted page.
type listView struct {
	path   string
	values url.Values
}

func newListView(path string, values url.Values) listView {
	clean := url.Values{}
	for key, entries := range values {
		if len(entries) > 0 && entries[0] != "" {
			clean.Set(key, entries[0])
		}
	}
	return listView{path: path, values: clean}
}

// URL is the list itself.
func (v listView) URL() string { return v.At(v.path) }

// At is another path (such as a drawer) carrying the list's query.
func (v listView) At(path string) string {
	if len(v.values) == 0 {
		return path
	}
	return path + "?" + v.values.Encode()
}

// With changes one parameter and returns to the first page.
func (v listView) With(key, value string) string {
	values := url.Values{}
	for name, entries := range v.values {
		values[name] = append([]string(nil), entries...)
	}
	values.Del("page")
	if value == "" {
		values.Del(key)
	} else {
		values.Set(key, value)
	}
	return listView{path: v.path, values: values}.URL()
}

// Without removes one filter.
func (v listView) Without(key string) string { return v.With(key, "") }

// Query is the list's query string without the leading "?".
func (v listView) Query() string { return v.values.Encode() }

// returnedView reads a form's "return" field, accepting only the given list path.
func returnedView(ctx contractshttp.Context, path string) listView {
	value := corehttp.LocalPath(ctx.Request().Input("return"), path)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Path != path {
		return listView{path: path, values: url.Values{}}
	}
	return newListView(path, parsed.Query())
}

// actor authorizes a state-changing administration request.
func actor(ctx contractshttp.Context, ability, back string) (uint, contractshttp.Response) {
	userID, err := signedIn(ctx)
	if err != nil {
		return 0, corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if !facades.Gate(ctx).Allows(ability, nil) {
		return 0, corehttp.ForbiddenResponse(ctx, corehttp.ResponseOptions{Redirect: back, Namespace: adminNamespace})
	}
	return userID, nil
}

// failure maps administration use-case errors to responses. Form errors return
// to the form with flashed input; other refusals return with a message.
func failure(ctx contractshttp.Context, err error, form, index string, old map[string]any) contractshttp.Response {
	options := corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace, Old: old}
	var validation *requests.ValidationError
	switch {
	case errors.As(err, &validation):
		options.Old, options.Errors = validation.Old, validation.Fields
		return corehttp.ValidationResponse(ctx, options)
	case errors.Is(err, requests.ErrInvalidID), errors.Is(err, contracts.ErrUserNotFound), errors.Is(err, contracts.ErrRoleNotFound), errors.Is(err, contracts.ErrPermissionNotFound):
		return corehttp.NotFoundResponse(ctx, corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrEmailAlreadyRegistered):
		options.Errors = map[string]string{"email": corehttp.Text(ctx, "access.an_account_with_this_email_already", nil)}
		return corehttp.ValidationResponse(ctx, options)
	case errors.Is(err, usecases.ErrRoleNameTaken):
		options.Errors = map[string]string{"name": corehttp.Text(ctx, "access.a_role_with_this_name_already", nil)}
		return corehttp.ValidationResponse(ctx, options)
	case errors.Is(err, usecases.ErrInvalidAccess):
		options.Errors = map[string]string{"access": corehttp.Text(ctx, "access.choose_roles_and_permissions_from_the", nil)}
		return corehttp.ValidationResponse(ctx, options)
	case errors.Is(err, usecases.ErrPrivilegeEscalation):
		options.Errors = map[string]string{"access": corehttp.Text(ctx, "access.you_can_only_grant_access_that", nil)}
		return corehttp.FailedResponse(ctx, contractshttp.StatusForbidden, corehttp.Text(ctx, "access.you_can_only_grant_access_that", nil), options)
	case errors.Is(err, usecases.ErrProtectedAccess):
		return corehttp.FailedResponse(ctx, contractshttp.StatusForbidden, corehttp.Text(ctx, "access.this_has_access_your_account_doesnt", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, contracts.ErrSSORequired):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.sso_break_glass_protected", nil), corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrSelfDeactivate):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.you_cant_deactivate_your_own_account", nil), corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrNoSelection):
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.select_at_least_one_account_first", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrSelfDelete):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.you_cant_delete_your_own_account", nil), corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrRoleHeld):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.you_cant_delete_a_role_you", nil), corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrNotInvited):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.this_account_is_not_waiting_for_an_invitation", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrSelfLink):
		return corehttp.FailedResponse(ctx, contractshttp.StatusForbidden, corehttp.Text(ctx, "access.link_self", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrNotActive):
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.account_not_active", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrTooManyRequests):
		return corehttp.FailedResponse(ctx, contractshttp.StatusTooManyRequests, corehttp.Text(ctx, "access.too_many_attempts", nil), corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	case errors.Is(err, usecases.ErrInvalidCredentials):
		return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Redirect: form, Namespace: adminNamespace, Errors: map[string]string{"current_password": corehttp.Text(ctx, "access.your_current_password_is_incorrect", nil)}})
	default:
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: index, Namespace: adminNamespace})
	}
}

// done confirms a completed change: JSON clients receive the payload and
// browsers return to the destination with a one-time confirmation.
func done(ctx contractshttp.Context, status int, message, destination string, payload any) contractshttp.Response {
	corehttp.FlashStatus(ctx, message)
	body := map[string]any{"message": message}
	if payload != nil {
		body["data"] = payload
	}
	if status == contractshttp.StatusCreated {
		return corehttp.CreatedResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
	}
	return corehttp.SuccessResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
}

type roleOption struct {
	ID          uint
	Name        string
	Slug        string
	Description string
	Permissions int
	// PermissionIDs lets the form mark permissions inherited from chosen roles.
	PermissionIDs string
	Checked       bool
	Disabled      bool
}

type permissionOption struct {
	ID          uint
	Name        string
	Description string
	Checked     bool
	Disabled    bool
	// Inherited names the selected roles that already grant this permission.
	Inherited []string
}

type permissionGroup struct {
	Key         string
	Module      string
	Permissions []permissionOption
	// Selected counts checked permissions; Inherited counts those granted by chosen roles.
	Selected  int
	Inherited int
}

func accessOptions(ctx contractshttp.Context, grantable usecases.Grantable, roles, permissions map[string]bool) ([]roleOption, []permissionGroup) {
	roleOptions := make([]roleOption, 0, len(grantable.Roles))
	inherited := map[uint][]string{}
	for _, role := range grantable.Roles {
		id := strconv.FormatUint(uint64(role.ID), 10)
		ids := make([]string, 0, len(role.Permissions))
		for _, permission := range role.Permissions {
			ids = append(ids, strconv.FormatUint(uint64(permission.ID), 10))
			if roles[id] {
				inherited[permission.ID] = append(inherited[permission.ID], roleDisplayName(ctx, role.DisplayName, role.Name))
			}
		}
		roleOptions = append(roleOptions, roleOption{ID: role.ID, Name: roleDisplayName(ctx, role.DisplayName, role.Name), Slug: role.Name, Description: labels.RoleDescription(ctx, role.Name, role.Description), Permissions: len(role.Permissions), PermissionIDs: strings.Join(ids, " "), Checked: roles[id], Disabled: !role.Allowed})
	}
	var groups []permissionGroup
	index := map[string]int{}
	for _, permission := range grantable.Permissions {
		i, ok := index[permission.Module]
		if !ok {
			i = len(groups)
			index[permission.Module] = i
			groups = append(groups, permissionGroup{Key: permission.Module, Module: ModuleLabel(ctx, permission.Module)})
		}
		id := strconv.FormatUint(uint64(permission.ID), 10)
		groups[i].Permissions = append(groups[i].Permissions, permissionOption{ID: permission.ID, Name: permission.Name, Description: labels.PermissionDescription(ctx, permission.Name, permission.Module, permission.Description), Checked: permissions[id], Disabled: !permission.Allowed, Inherited: inherited[permission.ID]})
		if permissions[id] {
			groups[i].Selected++
		}
		if len(inherited[permission.ID]) > 0 {
			groups[i].Inherited++
		}
	}
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Module < groups[j].Module })
	return roleOptions, groups
}

// selection reads old form input if present, falling back to current values.
func selection(old map[string]any, key string, current []uint) map[string]bool {
	set := map[string]bool{}
	if value, ok := old[key]; ok && value != nil {
		reflected := reflect.ValueOf(value)
		if reflected.Kind() == reflect.Slice {
			for i := 0; i < reflected.Len(); i++ {
				set[fmt.Sprint(reflected.Index(i).Interface())] = true
			}
		}
		return set
	}
	for _, id := range current {
		set[strconv.FormatUint(uint64(id), 10)] = true
	}
	return set
}

// oldInput is the input flashed back after a failed admin form.
func oldInput(ctx contractshttp.Context) map[string]any {
	if old := corehttp.PullForm(ctx, adminNamespace).Old; old != nil {
		return old
	}
	return map[string]any{}
}

func oldValue(old map[string]any, key, fallback string) string {
	if value, ok := old[key]; ok {
		return fmt.Sprint(value)
	}
	return fallback
}

// ModuleLabel names a permission's module in the reader's language: the
// module catalogue's app_name, else its key in sentence case.
func ModuleLabel(ctx contractshttp.Context, module string) string {
	key := module + ".app_name"
	if label, ok := corehttp.Lookup(ctx, key, nil); ok {
		return label
	}
	return corehttp.Sentence(strings.ReplaceAll(module, "_", " "))
}

func roleDisplayName(ctx contractshttp.Context, display, name string) string {
	return displayName(labels.RoleName(ctx, name, display), name)
}

func displayName(display, name string) string {
	if display != "" {
		return display
	}
	return name
}

func idPath(prefix string, id uint, suffix string) string {
	return prefix + idValue(id) + suffix
}

// idValue renders an ID as an exact decimal string. Tenant IDs exceed 2^53,
// so pages identify and submit records by this value, never a JSON number.
func idValue(id uint) string {
	return strconv.FormatUint(uint64(id), 10)
}
