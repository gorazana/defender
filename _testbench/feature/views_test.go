package feature_test

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"app/bootstrap"
	accessfixture "app/tests/packages/access/feature/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/core/http/inertiatest"
)

func TestAuthViewsParse(t *testing.T) {
	// The only Go template is now the Inertia document; page/form behavior is
	// exercised by React Auth tests and the routed integration test below.
	_, currentFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(currentFile), "../../../..", "core/resources/inertia/app.gohtml")
	views, err := template.New("app.gohtml").Funcs(template.FuncMap{
		"raw":            func(s string) template.HTML { return template.HTML(s) },
		"vite":           func(string) template.HTML { return `<script src="/build/assets/test.js" type="module"></script>` },
		"frontendNotice": func() template.HTML { return "" },
		"marshal":        func(v any) (template.JS, error) { b, err := json.Marshal(v); return template.JS(b), err },
	}).ParseFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{"access/auth/Login", "access/auth/Register", "access/auth/Account"} {
		t.Run(component, func(t *testing.T) {
			var output bytes.Buffer
			page := map[string]any{"component": component, "props": map[string]any{"csrf_token": "test-token", "title": "<script>unsafe</script>"}}
			if err := views.Execute(&output, map[string]any{"page": page}); err != nil {
				t.Fatal(err)
			}
			body := output.String()
			for _, expected := range []string{`/build/assets/`, `rel="apple-touch-icon"`, `name="color-scheme"`, `data-page="app"`, `"csrf_token":"test-token"`, component, `id="app"`} {
				if !strings.Contains(body, expected) {
					t.Errorf("root missing %q", expected)
				}
			}
			if strings.Contains(body, "<script>unsafe</script>") {
				t.Fatal("page props were not safely escaped")
			}
			if strings.Count(body, "<!DOCTYPE html>") != 1 || strings.Count(body, "</html>") != 1 {
				t.Fatal("duplicate document shell")
			}
		})
	}
}

func TestAuthViewsAreRegisteredWithGoravel(t *testing.T) {
	config := facades.Config()
	for key, value := range map[string]any{"TENANT_LANDLORD_DOMAINS": "example.com",
		"labels.product": "", "database.default": "sqlite",
		"database.connections.sqlite.database": filepath.Join(t.TempDir(), "test.sqlite"),
		"session.default":                      "file",
		"session.files":                        t.TempDir(),
		"session.gc_interval":                  -1,
		"hashing.bcrypt.rounds":                4,
		"inertia.vite.hot_file":                filepath.Join(t.TempDir(), "no-hot"),
		"inertia.vite.dev_url":                 "",
	} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	syntheticBuild := featuretest.ViteBuild(t)
	app := bootstrap.Boot()
	accessfixture.InstallLocalisation(t, app)
	if config.GetBool("access.registration_enabled") {
		t.Fatal("registration enabled by default")
	}
	disabledResponse, disabledErr := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/register", nil))
	if disabledErr != nil {
		t.Fatal(disabledErr)
	}
	if disabledResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled registration status %d", disabledResponse.StatusCode)
	}

	for _, requestPath := range []string{"/login", "/api/register"} {
		request := httptest.NewRequest(http.MethodPost, requestPath, strings.NewReader(strings.Repeat("x", (64<<10)+1)))
		request.ContentLength = -1
		response, err := app.MakeRoute().Test(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("unbounded %s: %d", requestPath, response.StatusCode)
		}
	}
	for _, requestPath := range []string{"/brand/README.md", "/brand/styles/package.json", "/brand/styles/tokens.css"} {
		response, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, requestPath, nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("source exposed %s: %d", requestPath, response.StatusCode)
		}
	}
	accessConfig := facades.ConfigFor("access")
	accessConfig.Add("access.registration_enabled", true)
	t.Cleanup(func() { accessConfig.Add("access.registration_enabled", false) })

	if got := app.MakeConfig().GetString("auth.guards.user.driver"); got != "session" {
		t.Fatalf("auth guard driver = %q, want session", got)
	}
	if got := app.MakeConfig().GetString("database.default"); got != "sqlite" {
		t.Fatalf("default database driver = %q, want sqlite", got)
	}
	for _, connection := range []string{"sqlite", "postgres"} {
		if got := app.MakeConfig().Get("database.connections." + connection + ".via"); got == nil {
			t.Errorf("%s database connection has no registered driver", connection)
		}
	}

	for _, viewPath := range app.MakeView().RegisteredViews() {
		if strings.Contains(filepath.ToSlash(viewPath), "modules/") {
			t.Fatalf("module Go views registered: %s", viewPath)
		}
	}

	for _, path := range []string{"/login", "/register"} {
		page := inertiatest.Visit(t, inertiatest.Client(app.MakeRoute()), path, "example.com")
		expected := map[string]string{"/login": "access/auth/Login", "/register": "access/auth/Register"}[path]
		if page.Component != expected {
			t.Fatalf("auth component = %s, want %s", page.Component, expected)
		}
	}
	response, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/login", nil))
	if err != nil {
		t.Fatalf("request auth login view: %v", err)
	}
	defer response.Body.Close()

	output, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read auth login response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("auth login status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if !strings.Contains(string(output), "Sign in") {
		t.Fatalf("rendered auth login view is missing expected content: %s", output)
	}
	if !strings.Contains(string(output), "access/auth/Login") || !strings.Contains(string(output), "/build/assets/") {
		t.Fatalf("auth login response did not render its layout and title: %s", output)
	}
	if response.Header.Get("X-Csrf-Token") == "" {
		t.Fatal("login response did not include a CSRF token")
	}
	cookies := response.Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response did not include a session cookie")
	}

	registerResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/register", nil))
	if err != nil {
		t.Fatalf("request auth register view: %v", err)
	}
	defer registerResponse.Body.Close()
	registerOutput, err := io.ReadAll(registerResponse.Body)
	if err != nil {
		t.Fatalf("read auth register response: %v", err)
	}
	if registerResponse.StatusCode != http.StatusOK || !strings.Contains(string(registerOutput), "access/auth/Register") || !strings.Contains(string(registerOutput), "/build/assets/") {
		t.Fatalf("auth register response = %d, body %s", registerResponse.StatusCode, registerOutput)
	}

	welcomeResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatalf("request core welcome page: %v", err)
	}
	defer welcomeResponse.Body.Close()
	welcomeOutput, err := io.ReadAll(welcomeResponse.Body)
	if err != nil {
		t.Fatalf("read core welcome response: %v", err)
	}
	// The public home is the CMS module's; without it "/" goes to sign-in,
	// whose page must carry the shared stylesheet instead.
	if !featuretest.ModuleInstalled("cms") {
		if welcomeResponse.StatusCode != http.StatusFound || welcomeResponse.Header.Get("Location") != "/login" {
			t.Fatalf("home without the CMS = %d to %q", welcomeResponse.StatusCode, welcomeResponse.Header.Get("Location"))
		}
		login, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/login", nil))
		if err != nil {
			t.Fatal(err)
		}
		defer login.Body.Close()
		if welcomeOutput, err = io.ReadAll(login.Body); err != nil {
			t.Fatal(err)
		}
	} else if welcomeResponse.StatusCode != http.StatusOK || !strings.Contains(string(welcomeOutput), `"component":"cms/public/Page"`) {
		t.Fatalf("public home response = %d, body %s", welcomeResponse.StatusCode, welcomeOutput)
	}
	if !strings.Contains(string(welcomeOutput), "/build/assets/") {
		t.Fatalf("core welcome page did not include the shared stylesheet: %s", welcomeOutput)
	}

	manifestFile := filepath.Join(config.GetString("inertia.vite.public_path"), config.GetString("inertia.vite.build_dir", "build"), ".vite", "manifest.json")
	manifestBytes, err := os.ReadFile(manifestFile)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]struct {
		CSS []string `json:"css"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	cssFiles := manifest["core/resources/js/app.tsx"].CSS
	if len(cssFiles) == 0 {
		t.Fatal("entry has no bundled foundation stylesheet")
	}
	foundTokens := false
	for _, file := range cssFiles {
		href := "/build/" + file
		if !strings.Contains(string(welcomeOutput), href) {
			t.Fatalf("missing CSS link %s", href)
		}
		response, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, href, nil))
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != 200 || !strings.Contains(response.Header.Get("Content-Type"), "text/css") {
			t.Fatalf("CSS %s not served", href)
		}
		if strings.Contains(string(data), "--ui-accent") {
			foundTokens = true
		}
	}
	if !foundTokens {
		if !syntheticBuild {
			t.Fatal("brand tokens missing from compiled foundation CSS")
		}
		// Only a real Vite build compiles the token stylesheet; linking and
		// serving the entry CSS were still checked above.
		t.Log("compiled brand-token check needs npm run build; not checked against the synthetic build")
	}

	brandResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/brand/styles/tokens.css", nil))
	if err != nil {
		t.Fatalf("request brand tokens: %v", err)
	}
	defer brandResponse.Body.Close()
	if brandResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("private brand source response status = %d, want %d", brandResponse.StatusCode, http.StatusNotFound)
	}
	for _, asset := range []string{
		"/public/site.webmanifest",
		"/brand/identity/favicon.svg",
		"/brand/identity/apple-180.png",
	} {
		assetResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, asset, nil))
		if err != nil {
			t.Fatalf("request shared head asset %s: %v", asset, err)
		}
		assetResponse.Body.Close()
		if assetResponse.StatusCode != http.StatusOK {
			t.Errorf("shared head asset %s status = %d, want %d", asset, assetResponse.StatusCode, http.StatusOK)
		}
		if asset == "/public/site.webmanifest" && !strings.Contains(assetResponse.Header.Get("Content-Type"), "application/manifest+json") {
			t.Errorf("manifest content type = %q, want application/manifest+json", assetResponse.Header.Get("Content-Type"))
		}
	}

	for _, retired := range []string{"/assets/core.css", "/assets/workspace.css", "/assets/auth.css", "/access-assets/auth.js", "/access-assets/auth.css", "/scripts/workspace.js", "/scripts/tables.js"} {
		res, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, retired, nil))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("retired asset %s status=%d", retired, res.StatusCode)
		}
	}

	accessConfig.Add("access.registration_enabled", false)
	for _, requestPath := range []string{"/register", "/api/register"} {
		request := httptest.NewRequest(http.MethodPost, requestPath, strings.NewReader(`{"email":"private@example.test"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-TOKEN", response.Header.Get("X-Csrf-Token"))
		request.AddCookie(cookies[0])
		result, err := app.MakeRoute().Test(request)
		if err != nil {
			t.Fatal(err)
		}
		result.Body.Close()
		if result.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled POST %s status %d", requestPath, result.StatusCode)
		}
	}
	accessConfig.Add("access.registration_enabled", true)
	loginRequest := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"email":"invalid","password":""}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	loginRequest.Header.Set("X-CSRF-TOKEN", response.Header.Get("X-Csrf-Token"))
	loginRequest.AddCookie(cookies[0])
	loginResponse, err := app.MakeRoute().Test(loginRequest)
	if err != nil {
		t.Fatalf("submit invalid auth login request: %v", err)
	}
	defer loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid login status = %d, want %d", loginResponse.StatusCode, http.StatusUnprocessableEntity)
	}
	if contentType := loginResponse.Header.Get("Content-Type"); !strings.Contains(contentType, "application/json") {
		t.Fatalf("invalid login response content type = %q, want JSON", contentType)
	}

	requestPage := func(path string) string {
		t.Helper()
		page := inertiatest.Visit(t, inertiatest.DoerFunc(func(req *http.Request) (*http.Response, error) {
			req.AddCookie(cookies[0])
			return app.MakeRoute().Test(req)
		}), path, "example.com")
		encoded, err := json.Marshal(page.Props)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}

	// JSON validation never flashes form state into the browser session.
	var flashed struct {
		Message string         `json:"message"`
		Errors  map[string]any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(requestPage("/login")), &flashed); err != nil || flashed.Message != "" || len(flashed.Errors) != 0 {
		t.Fatalf("JSON validation flashed errors into the browser session: %+v", flashed)
	}

	form := url.Values{
		"name": {"Saved name"}, "email": {"invalid-email"},
		"password": {"private-password"}, "password_confirmation": {"private-password"},
	}
	invalidRegister := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
	invalidRegister.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidRegister.Header.Set("X-CSRF-TOKEN", response.Header.Get("X-Csrf-Token"))
	invalidRegister.AddCookie(cookies[0])
	invalidResponse, err := app.MakeRoute().Test(invalidRegister)
	if err != nil {
		t.Fatalf("submit invalid browser registration: %v", err)
	}
	invalidResponse.Body.Close()
	if invalidResponse.StatusCode != http.StatusSeeOther || invalidResponse.Header.Get("Location") != "/register" {
		t.Fatalf("invalid registration = %d %q, want 303 /register", invalidResponse.StatusCode, invalidResponse.Header.Get("Location"))
	}
	invalidPage := requestPage("/register")
	var invalidProps map[string]any
	if err := json.Unmarshal([]byte(invalidPage), &invalidProps); err != nil {
		t.Fatal(err)
	}
	if invalidProps["message"] != "Some details need attention. Check the highlighted fields." || !strings.Contains(invalidPage, `"name":"Saved name"`) || !strings.Contains(invalidPage, `"email":"invalid-email"`) {
		t.Fatal("browser validation did not preserve errors and safe old input")
	}
	errors, _ := invalidProps["errors"].(map[string]any)
	if errors["email"] == nil || errors["email"] == "" {
		t.Fatal("registration lost its email field error")
	}
	if invalidProps["registration"] != true {
		t.Fatal("registration lost its form semantics")
	}
	if strings.Contains(invalidPage, "private-password") {
		t.Fatal("browser validation exposed a submitted password")
	}
	var again map[string]any
	if body := requestPage("/register"); json.Unmarshal([]byte(body), &again) != nil || again["message"] != "" || strings.Contains(body, `"name":"Saved name"`) {
		t.Fatal("browser validation flash data was not consumed once")
	}

	// GORA-04: built-in rules (required, email, min, confirmed) answer in the
	// request's language through the starter catalogue; the confirmation
	// mismatch stays under password_confirmation.
	for language, want := range map[string]map[string]string{
		"en": {"name": "This field is required.", "email": "Enter a valid email address.", "password": "Use at least 8 characters.", "password_confirmation": "The password confirmation does not match."},
		"fr": {"name": "Ce champ est obligatoire.", "email": "Saisissez une adresse e-mail valide.", "password": "Utilisez au moins 8 caractères.", "password_confirmation": "La confirmation du mot de passe ne correspond pas."},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"name":"","email":"not-an-email","password":"short","password_confirmation":"different"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Accept-Language", language)
		request.Header.Set("X-CSRF-TOKEN", response.Header.Get("X-Csrf-Token"))
		request.AddCookie(cookies[0])
		result, err := app.MakeRoute().Test(request)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Errors map[string]string `json:"errors"`
		}
		decodeErr := json.NewDecoder(result.Body).Decode(&body)
		result.Body.Close()
		if result.StatusCode != http.StatusUnprocessableEntity || decodeErr != nil {
			t.Fatalf("%s invalid registration = %d (%v)", language, result.StatusCode, decodeErr)
		}
		for field, message := range want {
			if body.Errors[field] != message {
				t.Errorf("%s %s error = %q, want %q (all: %v)", language, field, body.Errors[field], message, body.Errors)
			}
		}
	}

	apiResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodGet, "/api/me", nil))
	if err != nil {
		t.Fatalf("request current-user API: %v", err)
	}
	defer apiResponse.Body.Close()
	if apiResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d, want %d", apiResponse.StatusCode, http.StatusUnauthorized)
	}
	if contentType := apiResponse.Header.Get("Content-Type"); !strings.Contains(contentType, "application/json") {
		t.Fatalf("API response content type = %q, want JSON", contentType)
	}

	csrfResponse, err := app.MakeRoute().Test(httptest.NewRequest(http.MethodPost, "/api/logout", nil))
	if err != nil {
		t.Fatalf("request logout without CSRF token: %v", err)
	}
	defer csrfResponse.Body.Close()
	if csrfResponse.StatusCode != 419 {
		t.Fatalf("logout without CSRF token status = %d, want 419", csrfResponse.StatusCode)
	}
}
