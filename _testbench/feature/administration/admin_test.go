package administration_test

import (
	"encoding/json"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/workspace"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	contractsfoundation "github.com/goravel/framework/contracts/foundation"

	accessfixture "app/tests/packages/access/feature/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/core/http/inertiatest"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/testing/accounttest"
)

const password = "Local-admin-password-734!"

// client is a cookie-and-CSRF-aware browser for app.MakeRoute().Test.
type client struct {
	t      *testing.T
	app    contractsfoundation.Application
	cookie *http.Cookie
	token  string
}

func (c *client) do(method, path string, form url.Values, accept string) (*http.Response, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if method == http.MethodPost && c.token != "" {
		req.Header.Set("X-CSRF-TOKEN", c.token)
	}
	response, err := c.app.MakeRoute().Test(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, renewed := range response.Cookies() {
		if renewed.Value != "" && (c.cookie == nil || renewed.Name == c.cookie.Name) {
			c.cookie = renewed
		}
	}
	if token := response.Header.Get("X-Csrf-Token"); token != "" {
		c.token = token
	}
	return response, string(text)
}

func (c *client) get(path string) (*http.Response, string) {
	return c.do(http.MethodGet, path, nil, "")
}
func (c *client) post(path string, form url.Values) *http.Response {
	response, _ := c.do(http.MethodPost, path, form, "")
	return response
}

func (c *client) Do(req *http.Request) (*http.Response, error) {
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if req.Method == http.MethodPost && c.token != "" {
		req.Header.Set("X-CSRF-TOKEN", c.token)
	}
	res, err := c.app.MakeRoute().Test(req)
	if err == nil {
		for _, renewed := range res.Cookies() {
			if renewed.Value != "" && (c.cookie == nil || renewed.Name == c.cookie.Name) {
				c.cookie = renewed
			}
		}
		if token := res.Header.Get("X-Csrf-Token"); token != "" {
			c.token = token
		}
	}
	return res, err
}

func (c *client) visit(path string) inertiatest.Page {
	c.t.Helper()
	return inertiatest.Visit(c.t, c, path, "")
}

func login(t *testing.T, app contractsfoundation.Application, email, secret string) *client {
	t.Helper()
	c := &client{t: t, app: app}
	c.get("/login")
	response := c.post("/login", url.Values{"email": {email}, "password": {secret}})
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %s = %d", email, response.StatusCode)
	}
	c.get("/account") // refresh the rotated CSRF token
	return c
}

// tokenPath is the path of an absolute one-time link (ADR-23 R62.1).
func tokenPath(t *testing.T, link string) string {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil || (!strings.HasPrefix(parsed.Path, "/invitation/") && !strings.HasPrefix(parsed.Path, "/reset-password/")) {
		t.Fatalf("not an account link: %q", link)
	}
	return parsed.Path
}

// acceptInvitation accepts an invitation link through Defender's own
// accept route, choosing chosen; the accept signs the person in.
func acceptInvitation(t *testing.T, app contractsfoundation.Application, link, chosen string) *client {
	t.Helper()
	c := &client{t: t, app: app}
	path := tokenPath(t, link)
	c.get(path)
	response := c.post(path, url.Values{"password": {chosen}, "password_confirmation": {chosen}})
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") == path {
		t.Fatalf("accepting %s = %d %q", path, response.StatusCode, response.Header.Get("Location"))
	}
	c.get("/account") // refresh the rotated CSRF token
	return c
}

// redeemStatus posts a password to an account link and returns the status
// of Defender's JSON answer.
func redeemStatus(t *testing.T, app contractsfoundation.Application, link, chosen string) int {
	t.Helper()
	c := &client{t: t, app: app}
	path := tokenPath(t, link)
	c.get(path)
	if strings.HasPrefix(path, "/reset-password/") {
		path = "/api" + path
	}
	response, _ := c.do(http.MethodPost, path, url.Values{"password": {chosen}, "password_confirmation": {chosen}}, "application/json")
	return response.StatusCode
}

// revealedLink reads the one-time link of the next users page (ADR-23
// R62.1) and checks that a second render does not show it again.
func revealedLink(t *testing.T, admin *client, path, email, purpose string) string {
	t.Helper()
	reveal, _ := admin.visit(path).Props["linkReveal"].(map[string]any)
	link, _ := reveal["url"].(string)
	if reveal == nil || reveal["email"] != email || reveal["purpose"] != purpose || link == "" {
		t.Fatalf("one-time %s link = %v", purpose, reveal)
	}
	if again := admin.visit(path); again.Props["linkReveal"] != nil {
		t.Fatalf("the %s link was shown twice", purpose)
	}
	return link
}

func adminID(t *testing.T, app contractsfoundation.Application) uint {
	t.Helper()
	var admin entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "admin@example.test").FirstOrFail(&admin); err != nil {
		t.Fatal(err)
	}
	return admin.ID
}

func expect(t *testing.T, response *http.Response, status int, location string) {
	t.Helper()
	if response.StatusCode != status || (location != "" && response.Header.Get("Location") != location) {
		t.Fatalf("status %d location %q, want %d %q", response.StatusCode, response.Header.Get("Location"), status, location)
	}
}

func ids(t *testing.T, app contractsfoundation.Application, model any, column string, names ...string) []string {
	t.Helper()
	var values []string
	for _, name := range names {
		var id uint
		switch model.(type) {
		case *entities.Role:
			var role entities.Role
			if err := app.MakeOrm().Query().Where(column+" = ?", name).FirstOrFail(&role); err != nil {
				t.Fatal(err)
			}
			id = role.ID
		default:
			var permission entities.Permission
			if err := app.MakeOrm().Query().Where(column+" = ?", name).FirstOrFail(&permission); err != nil {
				t.Fatal(err)
			}
			id = permission.ID
		}
		values = append(values, strconvU(id))
	}
	return values
}

func strconvU(id uint) string {
	digits := []byte{}
	for id > 0 || len(digits) == 0 {
		digits = append([]byte{byte('0' + id%10)}, digits...)
		id /= 10
	}
	return string(digits)
}

func TestWorkspaceAndUserAdministration(t *testing.T) {
	config := facades.Config()
	for key, value := range map[string]any{"TENANT_LANDLORD_DOMAINS": "example.com",
		"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(t.TempDir(), "admin.sqlite"),
		"session.files": t.TempDir(), "session.gc_interval": -1, "hashing.bcrypt.rounds": 4,
		"AUTH_SEED_EMAIL": "admin@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Head Administrator",
	} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	app := accessfixture.Boot(t)
	accessfixture.InstallLocalisation(t, app)
	audit := accessfixture.InstallAudit(app)
	registry, registryErr := app.Make(corecontracts.WorkspaceRegistryBinding)
	if registryErr != nil {
		t.Fatal(registryErr)
	}
	launcher := registry.(*workspace.Registry)
	hasTenancy := false
	for _, registered := range launcher.Apps() {
		if registered.Key == "tenancy" {
			hasTenancy = true
		}
	}
	// Synthetic placeholders exercise overflow even in a landlord-only app.
	if err := launcher.Reserve(
		corecontracts.WorkspaceApp{
			Key: "logistics", Name: "Logistics", Icon: "dashboard", Group: workspace.GroupWork, Order: 10,
			Description: "Planned logistics.", Highlights: []string{"Delivery routes and stops"},
		},
		corecontracts.WorkspaceApp{Key: "overflow-alpha", Name: "Overflow Alpha", Icon: "dashboard", Group: workspace.GroupWork, Order: 100},
		corecontracts.WorkspaceApp{Key: "overflow-beta", Name: "Overflow Beta", Icon: "dashboard", Group: workspace.GroupWork, Order: 101},
		corecontracts.WorkspaceApp{Key: "overflow-gamma", Name: "Overflow Gamma", Icon: "dashboard", Group: workspace.GroupWork, Order: 102},
		corecontracts.WorkspaceApp{Key: "overflow-delta", Name: "Overflow Delta", Icon: "dashboard", Group: workspace.GroupWork, Order: 103},
		corecontracts.WorkspaceApp{Key: "overflow-epsilon", Name: "Overflow Epsilon", Icon: "dashboard", Group: workspace.GroupWork, Order: 104},
	); err != nil {
		t.Fatal(err)
	}
	if err := app.MakeArtisan().Call("migrate"); err != nil {
		t.Fatal(err)
	}
	if err := app.MakeArtisan().Call(accessfixture.InstallModulesCommand(t, app)); err != nil {
		t.Fatal(err)
	}
	if err := app.MakeArtisan().Call("db:seed"); err != nil {
		t.Fatal(err)
	}

	guest := &client{t: t, app: app}
	response, _ := guest.get("/admin/users")
	expect(t, response, http.StatusSeeOther, "/login")
	response, _ = guest.get("/workspaces/logistics")
	expect(t, response, http.StatusSeeOther, "/login")

	admin := login(t, app, "admin@example.test", password)
	// Keep the real Access app and the logistics placeholder visible before overflow.
	expect(t, admin.post("/workspace/settings", url.Values{
		"home_apps": {"6"}, "tile_labels": {"1"}, "arrange": {"1"}, "show_overview": {"1"},
		"show_updates": {"1"}, "show_recent": {"1"}, "show_dock": {"1"}, "dock_apps": {"6"}, "show_pinned": {"1"},
	}), http.StatusSeeOther, "/workspace/settings")
	expect(t, admin.post("/workspace/arrange", url.Values{"order[]": {"access", "logistics"}}), http.StatusSeeOther, "/dashboard?arrange=1")
	// PERF-F4 statement budget (PA-05): landlord Home answers every ability
	// from one permission set per request (was 159 statements).
	budget := accounttest.SignIn(t, app, "example.com", "admin@example.test", password)
	budget.AssertMaxQueries(55, func() { budget.Page("/dashboard") })
	// UX-W1-01: an account without roles serialises empty lists, never null
	// (the React list and drawer read their lengths).
	expect(t, admin.post("/admin/users", url.Values{"name": {"Roleless Person"}, "email": {"roleless@example.test"}, "password": {password}, "password_confirmation": {password}}), http.StatusSeeOther, "/admin/users")
	var roleless entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "roleless@example.test").FirstOrFail(&roleless); err != nil {
		t.Fatal(err)
	}
	for _, row := range admin.visit("/admin/users?q=roleless").Props["rows"].([]any) {
		if roles, ok := row.(map[string]any)["roles"].([]any); !ok || len(roles) != 0 {
			t.Fatalf("role-less row roles = %#v", row.(map[string]any)["roles"])
		}
	}
	view, _ := admin.visit("/admin/users/" + strconvU(roleless.ID)).Props["drawer"].(map[string]any)
	if data, _ := view["view"].(map[string]any); data == nil || data["roles"] == nil || data["effective"] == nil || data["directPermissions"] == nil {
		t.Fatalf("role-less detail has null lists: %#v", view)
	}
	// UX-W1-01: unknown paths render the core error page inside the shell.
	if missing := admin.visit("/no-such-page"); missing.Component != "core/workspace/Status" || missing.Props["code"] != float64(404) || missing.Props["shell"] == nil {
		t.Fatalf("signed-in 404 = %s code=%v shell=%v", missing.Component, missing.Props["code"], missing.Props["shell"] != nil)
	}

	// Explicit page inventory for the S5-04 props audit; Visit scans all props.
	for path, component := range map[string]string{
		"/apps": "core/workspace/Apps", "/help": "core/workspace/Help", "/account": "access/auth/Account",
		"/admin/roles/create": "access/admin/Roles",
	} {
		page := admin.visit(path)
		if page.Component != component {
			t.Fatalf("%s component=%s want %s", path, page.Component, component)
		}
	}

	// Workspace shell: launcher, placeholders, search, pins and recent visits.
	response, _ = admin.get("/dashboard")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("home launcher = %d", response.StatusCode)
	}
	if response.Header.Get("Content-Security-Policy") == "" || response.Header.Get("Cache-Control") != "no-store, private" {
		t.Fatal("workspace pages are missing security headers")
	}
	homePage := admin.visit("/dashboard")
	if homePage.Component != "core/workspace/Home" {
		t.Fatalf("home component = %s, want core/workspace/Home", homePage.Component)
	}
	// The plain starter registers no comparison periods: the Overview shows
	// values only, with no period select and no trend.
	if _, ok := homePage.Props["periods"]; ok {
		t.Fatalf("the plain starter offers periods: %#v", homePage.Props["periods"])
	}
	for _, metric := range homePage.Props["metrics"].([]any) {
		m := metric.(map[string]any)
		if m["value"] == nil || m["change"] != nil || m["trend"] != nil {
			t.Fatalf("a plain starter metric has a trend or no value: %#v", m)
		}
	}
	tiles, _ := homePage.Props["tiles"].([]any)
	foundUsersTile := false
	foundLogisticsTile := false
	for _, tile := range tiles {
		tm, _ := tile.(map[string]any)
		if tm["url"] == "/admin/users" {
			foundUsersTile = true
		}
		if tm["url"] == "/workspaces/logistics" {
			foundLogisticsTile = true
		}
	}
	if !foundUsersTile || !foundLogisticsTile || homePage.Props["moreApps"] != true {
		t.Fatalf("home launcher tiles incomplete: users=%v, logistics=%v, moreApps=%v", foundUsersTile, foundLogisticsTile, homePage.Props["moreApps"])
	}

	placeholderPage := admin.visit("/workspaces/logistics")
	if placeholderPage.Component != "core/workspace/AppPreview" {
		t.Fatalf("placeholder component = %s", placeholderPage.Component)
	}
	appMap, ok := placeholderPage.Props["app"].(map[string]any)
	if !ok || !appMap["placeholder"].(bool) {
		t.Fatalf("placeholder app = %v", placeholderPage.Props["app"])
	}
	response, _ = admin.get("/workspaces/access")
	expect(t, response, http.StatusSeeOther, "/admin/users")
	response, _ = admin.get("/workspaces/not-registered")
	expect(t, response, http.StatusNotFound, "")
	// UX-W1-01: unknown paths render the core error page inside the shell.

	// The Search module owns /search when installed; core's own search page
	// serves it otherwise. Either way its apps group is the shell's apps.
	searchComponent := "core/workspace/Search"
	if featuretest.ModuleInstalled(app, "search") {
		searchComponent = "search/Search"
	}
	searchPage := admin.visit("/search?q=delivery+routes")
	if searchPage.Component != searchComponent {
		t.Fatalf("search component = %s", searchPage.Component)
	}
	var results []any
	if searchComponent == "core/workspace/Search" {
		results, _ = searchPage.Props["results"].([]any)
	} else {
		for _, g := range searchPage.Props["groups"].([]any) {
			if group := g.(map[string]any); group["kind"] == "workspace.apps" {
				results, _ = group["results"].([]any)
			}
		}
	}
	foundLogistics := false
	foundUsers := false
	for _, r := range results {
		rm, _ := r.(map[string]any)
		if rm["url"] == "/workspaces/logistics" {
			foundLogistics = true
		}
		if rm["url"] == "/admin/users" {
			foundUsers = true
		}
	}
	if !foundLogistics || foundUsers {
		t.Fatal("search did not match app scope")
	}

	// Unsafe return paths fall back to a local page; flashes last one request.
	expect(t, admin.post("/workspace/pins", url.Values{"app": {"logistics"}, "return": {"//evil.example"}}), http.StatusSeeOther, "/apps")
	homePage = admin.visit("/dashboard")
	noticeMap, _ := homePage.Props["notice"].(map[string]any)
	if noticeMap == nil || noticeMap["message"] != "Pinned to your sidebar." {
		t.Fatalf("pin confirmation missing from home: %v", homePage.Props["notice"])
	}
	// Every rendered notice has its own id, so the browser shows a repeated
	// confirmation again (W4-FOLLOWUPS).
	firstID, _ := noticeMap["id"].(string)
	expect(t, admin.post("/workspace/pins", url.Values{"app": {"logistics"}, "return": {"/dashboard"}}), http.StatusSeeOther, "/dashboard")
	again, _ := admin.visit("/dashboard").Props["notice"].(map[string]any)
	if againID, _ := again["id"].(string); firstID == "" || againID == "" || againID == firstID {
		t.Fatalf("notice ids must be present and new for every notice: %q %v", firstID, again)
	}
	shellMap, _ := homePage.Props["shell"].(map[string]any)
	pinnedApps, _ := shellMap["pinned"].([]any)
	foundLogisticsPin := false
	for _, p := range pinnedApps {
		pm, _ := p.(map[string]any)
		if pm["name"] == "Logistics" {
			foundLogisticsPin = true
		}
	}
	if !foundLogisticsPin {
		t.Fatal("pin missing from shell")
	}
	visits, _ := homePage.Props["visits"].([]any)
	foundLogisticsVisit := false
	for _, v := range visits {
		vm, _ := v.(map[string]any)
		if appItem, ok := vm["app"].(map[string]any); ok && appItem["name"] == "Logistics" {
			foundLogisticsVisit = true
		}
	}
	if !foundLogisticsVisit {
		t.Fatal("recent visit missing from home")
	}

	expect(t, admin.post("/workspace/pins", url.Values{"app": {"not-registered"}, "return": {"/apps"}}), http.StatusSeeOther, "/apps")
	expect(t, admin.post("/workspace/pins", url.Values{"app": {"logistics"}, "action": {"unpin"}, "return": {"/dashboard"}}), http.StatusSeeOther, "/dashboard")
	homePage = admin.visit("/dashboard")
	shellMap, _ = homePage.Props["shell"].(map[string]any)
	pinnedApps, _ = shellMap["pinned"].([]any)
	for _, p := range pinnedApps {
		pm, _ := p.(map[string]any)
		if pm["name"] == "Logistics" {
			t.Fatal("unpin left the app in the sidebar")
		}
	}
	response, jsonHome := admin.do(http.MethodGet, "/dashboard", nil, "application/json")
	var payload struct {
		Data struct {
			Metrics []map[string]any `json:"metrics"`
		} `json:"data"`
	}
	expectedMetrics := 4 // Users, active accounts, roles and permissions.
	if hasTenancy {
		expectedMetrics++
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal([]byte(jsonHome), &payload) != nil || len(payload.Data.Metrics) != expectedMetrics {
		t.Fatalf("JSON home metrics = %d %s", response.StatusCode, jsonHome)
	}
	metricPaths := map[string]bool{}
	for _, metric := range payload.Data.Metrics {
		if href, ok := metric["href"].(string); ok {
			metricPaths[href] = true
		}
	}
	for _, href := range []string{"/admin/users", "/admin/users?status=active", "/admin/roles", "/admin/permissions"} {
		if !metricPaths[href] {
			t.Fatalf("JSON home is missing Defender metric %s: %s", href, jsonHome)
		}
	}

	// A limited role: workspace access and read-only user directory.
	permissions := ids(t, app, &entities.Permission{}, "name", "core.home.view", "access.users.view")
	expect(t, admin.post("/admin/roles", url.Values{"name": {"Not Valid"}, "display_name": {"Bad"}}), http.StatusSeeOther, "/admin/roles/create")
	response = admin.post("/admin/roles", url.Values{"name": {"office_viewer"}, "display_name": {"Office viewer"}, "description": {"Reads the user directory"}, "permissions[]": permissions})
	expect(t, response, http.StatusSeeOther, "/admin/roles")
	viewerRole := ids(t, app, &entities.Role{}, "name", "office_viewer")

	// Users: validation keeps safe input, creation assigns the role.
	expect(t, admin.post("/admin/users", url.Values{"name": {"Office Clerk"}, "email": {"not-an-email"}, "password": {password}, "password_confirmation": {"different"}}), http.StatusSeeOther, "/admin/users/create")
	createPage := admin.visit("/admin/users/create")
	if createPage.Component != "access/admin/Users" {
		t.Fatalf("component = %s, want access/admin/Users", createPage.Component)
	}
	drawerMap, ok := createPage.Props["drawer"].(map[string]any)
	if !ok || drawerMap == nil {
		t.Fatal("create drawer missing")
	}
	formMap, _ := drawerMap["form"].(map[string]any)
	if formMap == nil || formMap["name"] != "Office Clerk" {
		t.Fatalf("validation did not return safe input: %v", formMap)
	}
	errorsMap, _ := createPage.Props["errors"].(map[string]any)
	// PWD-01: the form has no password; one sent anyway is ignored.
	if errorsMap == nil || errorsMap["email"] == nil || errorsMap["password_confirmation"] != nil || errorsMap["password"] != nil {
		t.Fatalf("validation did not return field errors: %v", errorsMap)
	}
	rawJSON, _ := json.Marshal(createPage.Props)
	if strings.Contains(string(rawJSON), password) {
		t.Fatal("password echoed in page props")
	}
	// Drawers keep the list's query: a create from a filtered view returns to it.
	response = admin.post("/admin/users", url.Values{"name": {"Office Clerk"}, "email": {"Clerk@Example.test"}, "password": {password}, "password_confirmation": {password}, "roles[]": viewerRole, "return": {"/admin/users?sort=newest"}})
	expect(t, response, http.StatusSeeOther, "/admin/users?sort=newest")
	var clerkRecord entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "clerk@example.test").FirstOrFail(&clerkRecord); err != nil {
		t.Fatal(err)
	}
	clerkID := strconvU(clerkRecord.ID)
	// ADR-23 R62: every new account is invited; its invitation link is
	// shown once on the next users page, and nobody chooses its password.
	if clerkRecord.Status != "invited" {
		t.Fatalf("new account status = %q, want invited", clerkRecord.Status)
	}
	firstLink := revealedLink(t, admin, "/admin/users?sort=newest", "clerk@example.test", "invitation")
	pendingPage := admin.visit("/admin/users")
	pending, _ := pendingPage.Props["invitations"].([]any)
	listedClerk := false
	for _, p := range pending {
		pm, _ := p.(map[string]any)
		if pm["email"] == "clerk@example.test" && pm["newLinkAction"] == "/admin/users/"+clerkID+"/invitation" {
			listedClerk = true
		}
	}
	pendingJSON, _ := json.Marshal(pendingPage.Props)
	if !listedClerk || strings.Contains(string(pendingJSON), tokenPath(t, firstLink)) {
		t.Fatalf("pending invitations = %v (the link must not be listed)", pending)
	}
	// New link: the old link stops working, the new one works.
	expect(t, admin.post("/admin/users/"+clerkID+"/invitation", url.Values{"return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	clerkLink := revealedLink(t, admin, "/admin/users", "clerk@example.test", "invitation")
	if clerkLink == firstLink {
		t.Fatal("a new invitation link repeated the old one")
	}
	if status := redeemStatus(t, app, firstLink, password); status != http.StatusUnprocessableEntity {
		t.Fatalf("a replaced invitation link answered %d", status)
	}
	// Withdraw: the invited account goes and its link fails.
	expect(t, admin.post("/admin/users", url.Values{"name": {"Temp Hire"}, "email": {"temp@example.test"}}), http.StatusSeeOther, "/admin/users")
	tempLink := revealedLink(t, admin, "/admin/users", "temp@example.test", "invitation")
	var tempRecord entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "temp@example.test").FirstOrFail(&tempRecord); err != nil {
		t.Fatal(err)
	}
	expect(t, admin.post("/admin/users/"+strconvU(tempRecord.ID)+"/invitation/withdraw", url.Values{"return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	if n, err := app.MakeOrm().Query().Model(&entities.User{}).Where("email = ?", "temp@example.test").Count(); err != nil || n != 0 {
		t.Fatalf("withdrawn invitation kept its account: %d, %v", n, err)
	}
	if status := redeemStatus(t, app, tempLink, password); status != http.StatusUnprocessableEntity {
		t.Fatalf("a withdrawn invitation link answered %d", status)
	}
	if encoded, _ := json.Marshal(audit.Events(0, "access.link.issued")); strings.Contains(string(encoded), tokenPath(t, clerkLink)) || strings.Contains(string(encoded), tokenPath(t, tempLink)) {
		t.Fatal("the audit record holds a link")
	}
	if revoked := audit.Events(0, "access.link.revoked"); len(revoked) != 1 || revoked[0].SubjectID != strconvU(tempRecord.ID) {
		t.Fatalf("withdraw audit = %+v", revoked)
	}
	listPage := admin.visit("/admin/users?q=clerk&role=" + viewerRole[0])
	if listPage.Component != "access/admin/Users" {
		t.Fatalf("users component = %s", listPage.Component)
	}
	rows, _ := listPage.Props["rows"].([]any)
	foundClerk := false
	foundAdmin := false
	for _, r := range rows {
		rm, _ := r.(map[string]any)
		if rm["email"] == "clerk@example.test" {
			foundClerk = true
		}
		if rm["email"] == "admin@example.test" {
			foundAdmin = true
		}
	}
	chips, _ := listPage.Props["filterChips"].([]any)
	foundRoleChip := false
	for _, c := range chips {
		cm, _ := c.(map[string]any)
		if cm["label"] == "Role: Office viewer" {
			foundRoleChip = true
		}
	}
	if !foundClerk || foundAdmin || !foundRoleChip {
		t.Fatalf("user search and role filter failed: clerk=%v, admin=%v, chip=%v", foundClerk, foundAdmin, foundRoleChip)
	}
	userShellMap, _ := listPage.Props["shell"].(map[string]any)
	if userShellMap["active"] != "access" {
		t.Fatalf("active workspace = %v, want access", userShellMap["active"])
	}
	wildcardPage := admin.visit("/admin/users?q=%25")
	wildcardRows, _ := wildcardPage.Props["rows"].([]any)
	if len(wildcardRows) > 0 {
		t.Fatal("search treated % as a wildcard")
	}
	showPage := admin.visit("/admin/users/" + clerkID + "?q=clerk")
	showDrawer, _ := showPage.Props["drawer"].(map[string]any)
	if showDrawer == nil || showDrawer["kind"] != "view" || showDrawer["closeUrl"] != "/admin/users?q=clerk" {
		t.Fatalf("profile drawer is incomplete: %v", showDrawer)
	}
	viewData, _ := showDrawer["view"].(map[string]any)
	rolesList, _ := viewData["roles"].([]any)
	foundViewerRole := false
	for _, rl := range rolesList {
		if rl == "Office viewer" {
			foundViewerRole = true
		}
	}
	if !foundViewerRole || viewData["lastActive"] != nil {
		t.Fatalf("profile drawer data is incomplete: %v", viewData)
	}

	editPage := admin.visit("/admin/users/" + clerkID + "/edit")
	editDrawer, _ := editPage.Props["drawer"].(map[string]any)
	if editDrawer == nil || editDrawer["kind"] != "edit" {
		t.Fatalf("edit drawer is incomplete: %v", editDrawer)
	}
	editForm, _ := editDrawer["form"].(map[string]any)
	if editForm == nil || editForm["name"] != "Office Clerk" || editForm["status"] != "active" {
		t.Fatalf("edit form is incomplete: %v", editForm)
	}
	permGroups, _ := editForm["permissionGroups"].([]any)
	foundInherited := false
	for _, g := range permGroups {
		gm, _ := g.(map[string]any)
		perms, _ := gm["permissions"].([]any)
		for _, p := range perms {
			pm, _ := p.(map[string]any)
			inh, _ := pm["inherited"].([]any)
			if len(inh) > 0 {
				foundInherited = true
			}
		}
	}
	if !foundInherited {
		t.Fatal("edit drawer missing inherited permission marker")
	}
	expect(t, admin.post("/admin/users", url.Values{"name": {"Twin"}, "email": {"clerk@example.test"}, "password": {password}, "password_confirmation": {password}}), http.StatusSeeOther, "/admin/users/create")
	// Unsafe return paths fall back to the list.
	expect(t, admin.post("/admin/users", url.Values{"name": {"Twin"}, "email": {"bad"}, "return": {"https://evil.example/admin/users"}}), http.StatusSeeOther, "/admin/users/create")

	// The clerk accepts the invitation, choosing their own password. Then
	// no invitation row or action is left.
	clerk := acceptInvitation(t, app, clerkLink, password)
	for _, p := range func() []any { v, _ := admin.visit("/admin/users").Props["invitations"].([]any); return v }() {
		if pm, _ := p.(map[string]any); pm["email"] == "clerk@example.test" {
			t.Fatal("an accepted invitation is still listed")
		}
	}
	if view, _ := admin.visit("/admin/users/" + clerkID).Props["drawer"].(map[string]any); view != nil {
		if data, _ := view["view"].(map[string]any); data["inviteAction"] != nil || data["withdrawAction"] != nil {
			t.Fatalf("an accepted account offers invitation actions: %v", data)
		}
	}

	// The clerk can read the directory but cannot change anything.
	response, _ = clerk.get("/admin/users")
	expect(t, response, http.StatusOK, "")
	for _, path := range []string{"/admin/users/create", "/admin/roles", "/admin/permissions", "/admin/users/" + clerkID + "/edit"} {
		response, page := clerk.get(path)
		if response.StatusCode != http.StatusForbidden || !strings.Contains(page, "This workspace needs permission") {
			t.Fatalf("clerk GET %s = %d", path, response.StatusCode)
		}
		deniedPage := clerk.visit(path)
		if deniedPage.Component != "core/workspace/Status" {
			t.Fatalf("denied component = %s", deniedPage.Component)
		}
		status := deniedPage.Props["status"].(map[string]any)
		if status["heading"] != "This workspace needs permission." {
			t.Fatal("permission denial message changed")
		}
	}
	response, _ = clerk.do(http.MethodPost, "/admin/users", url.Values{"name": {"x"}, "email": {"x@example.test"}, "password": {password}, "password_confirmation": {password}}, "application/json")
	expect(t, response, http.StatusForbidden, "")
	response, _ = clerk.do(http.MethodPost, "/admin/users/"+clerkID+"/delete", url.Values{}, "application/json")
	expect(t, response, http.StatusForbidden, "")
	clerkHomePage := clerk.visit("/dashboard")
	clerkTiles, _ := clerkHomePage.Props["tiles"].([]any)
	clerkFoundUsers := false
	clerkFoundRoles := false
	for _, tile := range clerkTiles {
		tm, _ := tile.(map[string]any)
		if tm["url"] == "/admin/users" {
			clerkFoundUsers = true
		}
		if tm["url"] == "/admin/roles" {
			clerkFoundRoles = true
		}
	}
	if !clerkFoundUsers || clerkFoundRoles {
		t.Fatal("launcher ignored the clerk's grants")
	}

	// Nobody sends themselves a reset link through administration.
	response, _ = admin.do(http.MethodPost, "/admin/users/"+strconvU(adminID(t, app))+"/reset-link", url.Values{}, "application/json")
	expect(t, response, http.StatusForbidden, "")

	// Admin edits the clerk: role removed, direct grant added.
	expect(t, admin.post("/admin/users/"+clerkID, url.Values{"name": {"Office Clerk"}, "email": {"clerk@example.test"}, "permissions[]": ids(t, app, &entities.Permission{}, "name", "core.home.view")}), http.StatusSeeOther, "/admin/users")
	response, _ = clerk.get("/admin/users")
	expect(t, response, http.StatusForbidden, "")
	response, _ = clerk.get("/dashboard")
	expect(t, response, http.StatusOK, "")

	accountPage := clerk.visit("/account")
	if accountPage.Component != "access/auth/Account" {
		t.Fatalf("account component = %s", accountPage.Component)
	}
	if accountPage.Props["can_view_dashboard"] != true || accountPage.Props["dashboard_url"] != "/dashboard" {
		t.Fatal("account did not advertise its granted Core Home route")
	}
	accountJSON, _ := json.Marshal(accountPage.Props)
	if !strings.Contains(string(accountJSON), "clerk@example.test") || !strings.Contains(string(accountJSON), "core.home.view") {
		t.Fatal("account details or effective permissions missing")
	}
	if strings.Contains(string(accountJSON), password) || strings.Contains(string(accountJSON), "password_hash") {
		t.Fatal("account props exposed credentials")
	}

	// The clerk changes their own password. A second device's session and a
	// replay of the pre-change cookie are revoked; the current session is
	// renewed with a new session ID and CSRF token.
	otherDevice := login(t, app, "clerk@example.test", password)
	expect(t, clerk.post("/account/password", url.Values{"current_password": {"wrong"}, "password": {"New-clerk-pass-1"}, "password_confirmation": {"New-clerk-pass-1"}}), http.StatusSeeOther, "/account#password")
	beforeCookie, beforeToken := *clerk.cookie, clerk.token
	expect(t, clerk.post("/account/password", url.Values{"current_password": {password}, "password": {"New-clerk-pass-1"}, "password_confirmation": {"New-clerk-pass-1"}}), http.StatusSeeOther, "/account")
	if clerk.cookie.Value == beforeCookie.Value {
		t.Fatal("password change kept the session ID")
	}
	response, _ = clerk.get("/dashboard")
	expect(t, response, http.StatusOK, "")
	if clerk.token == "" || clerk.token == beforeToken {
		t.Fatal("password change did not rotate the CSRF token")
	}
	response, _ = otherDevice.get("/dashboard")
	expect(t, response, http.StatusSeeOther, "/login")
	replay := &client{t: t, app: app, cookie: &beforeCookie, token: beforeToken}
	response, _ = replay.get("/dashboard")
	expect(t, response, http.StatusSeeOther, "/login")

	// ADR-23 R62.4: an administrator sends the clerk a reset link (a chosen
	// password is ignored), shown once. The clerk chooses their own
	// password; every session they hold ends then. The audit record never
	// holds the link or a password.
	expect(t, admin.post("/admin/users/"+clerkID+"/reset-link", url.Values{"password": {"Operator-chosen-123!"}, "password_confirmation": {"Operator-chosen-123!"}}), http.StatusSeeOther, "/admin/users")
	resetLink := revealedLink(t, admin, "/admin/users", "clerk@example.test", "reset")
	response, _ = clerk.get("/dashboard")
	expect(t, response, http.StatusOK, "")
	if status := redeemStatus(t, app, resetLink, "New-clerk-pass-2"); status != http.StatusOK {
		t.Fatalf("redeeming the reset link = %d", status)
	}
	response, _ = clerk.get("/dashboard")
	expect(t, response, http.StatusSeeOther, "/login")
	if status := redeemStatus(t, app, resetLink, "New-clerk-pass-3"); status == http.StatusOK {
		t.Fatal("a reset link was redeemed twice")
	}
	issued := audit.Events(0, "access.link.issued")
	resetIssued := false
	for _, event := range issued {
		if event.SubjectID == clerkID && event.Metadata["purpose"] == "reset" && event.Metadata["entry"] == "admin" && event.Outcome == corecontracts.AuditSuccess {
			resetIssued = true
		}
	}
	if !resetIssued {
		t.Fatalf("reset link audit = %+v", issued)
	}
	if redeemed := audit.Events(0, "access.link.redeemed"); len(redeemed) == 0 {
		t.Fatal("no redemption was audited")
	}
	for _, kind := range []string{"access.link.issued", "access.link.redeemed", "access.link.revoked"} {
		if encoded, _ := json.Marshal(audit.Events(0, kind)); strings.Contains(string(encoded), tokenPath(t, resetLink)) || strings.Contains(string(encoded), "Operator-chosen-123!") || strings.Contains(string(encoded), "New-clerk-pass-2") {
			t.Fatalf("the %s audit record holds a link or a password", kind)
		}
	}
	clerk = login(t, app, "clerk@example.test", "New-clerk-pass-2")
	lastActivePage := admin.visit("/admin/users?sort=last_active")
	laRows, _ := lastActivePage.Props["rows"].([]any)
	for _, r := range laRows {
		rm, _ := r.(map[string]any)
		if rm["email"] == "clerk@example.test" && rm["lastActive"] == nil {
			t.Fatal("sign-ins were not recorded")
		}
	}

	// Deactivation ends the session and blocks sign-in; bulk actions reactivate.
	expect(t, admin.post("/admin/users/"+clerkID+"/status", url.Values{"status": {"inactive"}, "return": {"/admin/users?status=active"}}), http.StatusSeeOther, "/admin/users?status=active")
	response, _ = clerk.get("/dashboard")
	expect(t, response, http.StatusSeeOther, "/login")
	locked := &client{t: t, app: app}
	locked.get("/login")
	// SEC-015: refused with the same answer as a wrong password.
	response, _ = locked.do(http.MethodPost, "/login", url.Values{"email": {"clerk@example.test"}, "password": {"New-clerk-pass-2"}}, "application/json")
	expect(t, response, http.StatusUnauthorized, "")
	inactivePage := admin.visit("/admin/users?status=inactive")
	inactiveRows, _ := inactivePage.Props["rows"].([]any)
	foundInactiveClerk := false
	foundInactiveAdmin := false
	for _, r := range inactiveRows {
		rm, _ := r.(map[string]any)
		if rm["email"] == "clerk@example.test" {
			foundInactiveClerk = true
		}
		if rm["email"] == "admin@example.test" {
			foundInactiveAdmin = true
		}
	}
	if !foundInactiveClerk || foundInactiveAdmin {
		t.Fatalf("status filter failed: clerk=%v, admin=%v", foundInactiveClerk, foundInactiveAdmin)
	}
	expect(t, admin.post("/admin/users/bulk", url.Values{"action": {"activate"}, "ids[]": {clerkID}, "return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	expect(t, admin.post("/admin/users/bulk", url.Values{"action": {"role:" + viewerRole[0]}, "ids[]": {clerkID}, "return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	clerk = login(t, app, "clerk@example.test", "New-clerk-pass-2")
	response, _ = clerk.get("/admin/users")
	expect(t, response, http.StatusOK, "")
	response, _ = admin.do(http.MethodPost, "/admin/users/bulk", url.Values{"action": {"drop"}, "ids[]": {clerkID}}, "application/json")
	expect(t, response, http.StatusUnprocessableEntity, "")
	// API clients get one record without the directory page (PERF-012).
	response, recordJSON := admin.do(http.MethodGet, "/admin/users/"+clerkID, nil, "application/json")
	expect(t, response, http.StatusOK, "")
	if !strings.Contains(recordJSON, `"clerk@example.test"`) || strings.Contains(recordJSON, `"rows"`) || strings.Contains(recordJSON, password) {
		t.Fatalf("user record JSON = %s", recordJSON)
	}
	anonymous := &client{t: t, app: app}
	response, _ = anonymous.do(http.MethodGet, "/admin/users/"+clerkID, nil, "application/json")
	expect(t, response, http.StatusUnauthorized, "")
	// Identifier lists are bounded before any lookup (SEC-009).
	oversized := make([]string, requests.MaxIDs+1)
	for i := range oversized {
		oversized[i] = clerkID
	}
	response, _ = admin.do(http.MethodPost, "/admin/users/bulk", url.Values{"action": {"deactivate"}, "ids[]": oversized}, "application/json")
	expect(t, response, http.StatusUnprocessableEntity, "")
	response, _ = clerk.get("/admin/users")
	expect(t, response, http.StatusOK, "")
	response, csvBody := admin.get("/admin/users/export?q=clerk")
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/csv") || !strings.Contains(csvBody, "clerk@example.test") || strings.Contains(csvBody, "admin@example.test") {
		t.Fatalf("export = %d %q", response.StatusCode, csvBody)
	}

	// Self-protection and deletion.
	var self entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "admin@example.test").FirstOrFail(&self); err != nil {
		t.Fatal(err)
	}
	response, _ = admin.do(http.MethodPost, "/admin/users/"+strconvU(self.ID)+"/delete", url.Values{}, "application/json")
	expect(t, response, http.StatusConflict, "")
	response, _ = admin.do(http.MethodPost, "/admin/users/"+strconvU(self.ID)+"/status", url.Values{"status": {"inactive"}}, "application/json")
	expect(t, response, http.StatusConflict, "")
	adminRole := ids(t, app, &entities.Role{}, "name", "administrator")
	response, _ = admin.do(http.MethodPost, "/admin/roles/"+adminRole[0]+"/delete", url.Values{}, "application/json")
	expect(t, response, http.StatusConflict, "")
	expect(t, admin.post("/admin/users/"+clerkID+"/delete", url.Values{}), http.StatusSeeOther, "/admin/users")
	response, _ = admin.get("/admin/users/" + clerkID)
	expect(t, response, http.StatusSeeOther, "/admin/users")
	var grants int64
	grants, err := app.MakeOrm().Query().Model(&entities.PermissionUser{}).Where("user_id = ?", clerkID).Count()
	if err != nil || grants != 0 {
		t.Fatalf("deleted user's grants remain: %d %v", grants, err)
	}
	response, csvBody = admin.get("/admin/users/export?ids=" + strconvU(self.ID))
	if !strings.Contains(csvBody, "admin@example.test") || strings.Count(strings.TrimSpace(csvBody), "\n") != 1 {
		t.Fatalf("export selected = %q", csvBody)
	}
	response, _ = admin.do(http.MethodPost, "/admin/roles/bulk", url.Values{"action": {"delete"}, "ids[]": adminRole}, "application/json")
	expect(t, response, http.StatusConflict, "")
	expect(t, admin.post("/admin/roles/bulk", url.Values{"action": {"delete"}, "ids[]": viewerRole, "return": {"/admin/roles"}}), http.StatusSeeOther, "/admin/roles")
	if exists, _ := app.MakeOrm().Query().Model(&entities.Role{}).Where("name = ?", "office_viewer").Exists(); exists {
		t.Fatal("bulk delete kept the role")
	}
	permissionsPage := admin.visit("/admin/permissions?q=access.users.view")
	if permissionsPage.Component != "access/admin/Permissions" {
		t.Fatalf("permission component = %s", permissionsPage.Component)
	}
	permissionRows, _ := permissionsPage.Props["rows"].([]any)
	if len(permissionRows) != 1 {
		t.Fatalf("filtered permissions = %v", permissionRows)
	}
	permission := permissionRows[0].(map[string]any)
	if permission["name"] != "access.users.view" {
		t.Fatal("permission missing")
	}
	permissionJSON, _ := json.Marshal(permission)
	if !strings.Contains(string(permissionJSON), "Administrator") || !strings.Contains(string(permissionJSON), "/admin/roles?permission=access.users.view") {
		t.Fatal("permission catalogue role grants or menu missing")
	}
	permissionsPage = admin.visit("/admin/permissions?per_page=10")
	permissionRows, _ = permissionsPage.Props["rows"].([]any)
	pagination := permissionsPage.Props["pagination"].(map[string]any)
	if len(permissionRows) != 10 || pagination["from"] != float64(1) || pagination["to"] != float64(10) || pagination["hasNext"] != true {
		t.Fatalf("permission catalogue is not paged: %v", pagination)
	}
	rolesPage := admin.visit("/admin/roles?permission=access.users.view")
	if rolesPage.Component != "access/admin/Roles" {
		t.Fatalf("component = %s, want access/admin/Roles", rolesPage.Component)
	}
	roleRows, _ := rolesPage.Props["rows"].([]any)
	hasAdmin := false
	hasBursar := false
	for _, r := range roleRows {
		rm, _ := r.(map[string]any)
		if rm["name"] == "Administrator" {
			hasAdmin = true
		}
		if rm["name"] == "Bursar" {
			hasBursar = true
		}
	}
	roleChips, _ := rolesPage.Props["filter_chips"].([]any)
	hasChip := false
	for _, c := range roleChips {
		cm, _ := c.(map[string]any)
		if cm["label"] == "Grants access.users.view" {
			hasChip = true
		}
	}
	if !hasChip || !hasAdmin || hasBursar {
		t.Fatalf("role permission filter failed: chip=%v, admin=%v, bursar=%v", hasChip, hasAdmin, hasBursar)
	}
	for _, path := range []string{"/admin/roles/" + adminRole[0], "/admin/roles/" + adminRole[0] + "/edit"} {
		if page := admin.visit(path); page.Component != "access/admin/Roles" {
			t.Fatalf("role record component=%s", page.Component)
		}
	}
	response, csvBody = admin.get("/admin/roles/export?usage=used")
	if response.StatusCode != http.StatusOK || !strings.Contains(csvBody, "administrator") || strings.Contains(csvBody, "bursar") {
		t.Fatalf("role export = %d %q", response.StatusCode, csvBody)
	}
	response, csvBody = admin.get("/admin/permissions/export?module=access")
	if response.StatusCode != http.StatusOK || !strings.Contains(csvBody, "access.users.view") || strings.Contains(csvBody, "tenancy.tenants.view") {
		t.Fatalf("permission export = %d", response.StatusCode)
	}
	// Workspace settings: saved per account and applied to Home and the dock.
	expect(t, admin.post("/workspace/settings", url.Values{"tile_size": {"large"}, "columns": {"5"}, "home_apps": {"8"}, "arrange": {"1"}, "show_overview": {"1"}, "dock_apps": {"3"}, "density": {"compact"}}), http.StatusSeeOther, "/workspace/settings")
	homePage = admin.visit("/dashboard")
	shellMap, _ = homePage.Props["shell"].(map[string]any)
	settingsMap, _ := shellMap["settings"].(map[string]any)
	if settingsMap["columns"] != float64(5) || settingsMap["tileSize"] != "large" || settingsMap["density"] != "compact" {
		t.Fatalf("workspace settings were not applied: %v", settingsMap)
	}
	// Reverse the default order with Tenancy when installed; the landlord-only
	// app exercises the same ordering behavior against the logistics fixture.
	comparisonApp := "logistics"
	if hasTenancy {
		comparisonApp = "tenancy"
	}
	expect(t, admin.post("/workspace/arrange", url.Values{"order[]": {"access", comparisonApp}}), http.StatusSeeOther, "/dashboard?arrange=1")
	arrangePage := admin.visit("/dashboard?arrange=1")
	arrangeTiles, _ := arrangePage.Props["tiles"].([]any)
	accessIdx, comparisonIdx := -1, -1
	for idx, tile := range arrangeTiles {
		tm, _ := tile.(map[string]any)
		if tm["key"] == "access" {
			accessIdx = idx
		}
		if tm["key"] == comparisonApp {
			comparisonIdx = idx
		}
	}
	if accessIdx == -1 || comparisonIdx == -1 || accessIdx > comparisonIdx {
		t.Fatalf("launcher order was not saved: access=%d, %s=%d", accessIdx, comparisonApp, comparisonIdx)
	}
	expect(t, admin.post("/workspace/theme", url.Values{"theme": {"dark"}, "return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	themePage := admin.visit("/admin/users")
	themeShell, _ := themePage.Props["shell"].(map[string]any)
	themeSettings, _ := themeShell["settings"].(map[string]any)
	if themeSettings["theme"] != "dark" {
		t.Fatalf("the theme was not applied: %v", themeSettings)
	}
	expect(t, admin.post("/workspace/theme", url.Values{"theme": {"neon"}, "return": {"/admin/users"}}), http.StatusSeeOther, "/admin/users")
	expect(t, admin.post("/workspace/settings", url.Values{"reset": {"all"}}), http.StatusSeeOther, "/workspace/settings")
	settingsPage := admin.visit("/workspace/settings")
	settingsData, _ := settingsPage.Props["settings"].(map[string]any)
	if settingsData["show_dock"] != true {
		t.Fatalf("settings reset did not restore defaults: %v", settingsData)
	}
}
