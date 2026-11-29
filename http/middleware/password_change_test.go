package middleware

import (
	"testing"

	contractshttp "github.com/goravel/framework/contracts/http"
	mockshttp "github.com/goravel/framework/mocks/http"
)

// The allowed paths pass without reading the identity; anonymous and
// unflagged requests pass after one check.
func TestPasswordChangeLetsAllowedAndUnheldRequestsThrough(t *testing.T) {
	for _, tc := range []struct {
		path    string
		held    bool
		checked bool
	}{
		{path: "/password/change", held: true},
		{path: "/api/password/change", held: true},
		{path: "/logout", held: true},
		{path: "/api/logout", held: true},
		{path: "/login", held: true},
		{path: "/login/two-factor", held: true},
		{path: "/dashboard", checked: true},
		{path: "/api/me", checked: true},
	} {
		ctx := mockshttp.NewContext(t)
		request := mockshttp.NewContextRequest(t)
		ctx.EXPECT().Request().Return(request)
		request.EXPECT().Path().Return(tc.path)
		request.EXPECT().Next().Once()
		checked := false
		RequirePasswordChange(func(contractshttp.Context) (bool, error) {
			checked = true
			return tc.held && !tc.checked, nil
		}).Handle(ctx)
		if checked != tc.checked {
			t.Fatalf("%s: identity checked = %v", tc.path, checked)
		}
	}
}
