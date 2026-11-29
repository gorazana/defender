package requests

import (
	"errors"
	corehttp "github.com/gorazana/core/http"
	"strconv"
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"
	contractsvalidation "github.com/goravel/framework/contracts/validation"
	frameworkvalidation "github.com/goravel/framework/validation"

	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

var ErrInvalidID = errors.New("invalid identifier")

// MaxIDs bounds every submitted identifier list (bulk selections and grant
// lists). It exceeds any page size and a large permission catalogue.
const MaxIDs = 500

// RouteID reads a positive numeric route parameter.
func RouteID(ctx contractshttp.Context, name string) (uint, error) {
	id, err := strconv.ParseUint(ctx.Request().Route(name), 10, strconv.IntSize)
	if err != nil || id == 0 {
		return 0, ErrInvalidID
	}
	return uint(id), nil
}

// IDs reads a checkbox list such as roles[]=1&roles[]=2. Any non-numeric value
// rejects the whole list rather than silently dropping an assignment.
func IDs(ctx contractshttp.Context, field string) ([]uint, []string, error) {
	raw := ctx.Request().InputArray(field)
	if len(raw) == 0 {
		raw = ctx.Request().InputArray(field + "[]")
	}
	if len(raw) > MaxIDs {
		return nil, nil, ErrInvalidID
	}
	ids := make([]uint, 0, len(raw))
	values := make([]string, 0, len(raw))
	for _, value := range raw {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		id, err := strconv.ParseUint(value, 10, strconv.IntSize)
		if err != nil || id == 0 {
			return nil, nil, ErrInvalidID
		}
		ids = append(ids, uint(id))
		values = append(values, value)
	}
	return ids, values, nil
}

// rulePriority picks one message per field deterministically: Goravel keeps
// a field's failures in a map (framework validation/errors.go), so One(field)
// would vary between runs when two rules fail.
var rulePriority = []string{"required", "string", "email", "in", "min", "max"}

// fieldErrors reads one message per field. Goravel reports `confirmed` on
// the confirmed field (password); the form shows that message under its
// confirmation input, where it takes precedence as before.
func fieldErrors(fields []string, failed contractsvalidation.Errors) map[string]string {
	messages := make(map[string]string)
	confirmations := make(map[string]string)
	for _, field := range fields {
		rules := failed.Get(field)
		if message, ok := rules["confirmed"]; ok {
			confirmations[field+"_confirmation"] = message
		}
		for _, rule := range rulePriority {
			if message, ok := rules[rule]; ok {
				messages[field] = message
				break
			}
		}
		if _, ok := messages[field]; !ok {
			for rule, message := range rules {
				if rule != "confirmed" {
					messages[field] = message
					break
				}
			}
		}
	}
	for field, message := range confirmations {
		messages[field] = message
	}
	return messages
}

// passwordMessages are the request messages for a password with a
// confirmation: built-in rule messages plus the established mismatch text.
func passwordMessages(ctx contractshttp.Context, fields map[string]string) contractsvalidation.Option {
	if fields == nil {
		fields = map[string]string{}
	}
	fields["password.confirmed"] = corehttp.Text(ctx, "access.the_password_confirmation_does_not_match", nil)
	return corehttp.ValidationMessages(ctx, fields)
}

// MaxPasswordBytes is bcrypt's input limit. Goravel's `max:72` counts
// runes (validation/utils.go getSize: utf8.RuneCountInString), so it is not
// equivalent for non-ASCII passwords and this byte check stays.
const MaxPasswordBytes = 72

// ParseUser validates the administration user form. It reads no password:
// a new account receives a generated temporary password (PWD-01), and any
// password field a client still sends is ignored, never echoed back.
func ParseUser(ctx contractshttp.Context, creating bool) (usecases.UserInput, error) {
	rules := map[string]any{
		"name":  "required|string|max:100",
		"email": "required|email|max:255",
	}
	invite := creating && ctx.Request().Input("invite") == "1"
	rules["status"] = "in:" + domain.StatusActive + "," + domain.StatusInactive
	validator, err := ctx.Request().Validate(rules, frameworkvalidation.PrepareForValidation(normalizeFields),
		passwordMessages(ctx, map[string]string{"status.in": corehttp.Text(ctx, "access.choose_active_or_inactive", nil)}))
	if err != nil {
		return usecases.UserInput{}, err
	}
	input := usecases.UserInput{
		Name:   strings.TrimSpace(ctx.Request().Input("name")),
		Email:  strings.ToLower(strings.TrimSpace(ctx.Request().Input("email"))),
		Status: strings.TrimSpace(ctx.Request().Input("status")),
		Invite: invite,
	}
	roleIDs, roleValues, roleErr := IDs(ctx, "roles")
	permissionIDs, permissionValues, permissionErr := IDs(ctx, "permissions")
	old := map[string]any{"name": input.Name, "email": input.Email, "status": input.Status, "roles": roleValues, "permissions": permissionValues}
	fields := map[string]string{}
	if validator.Fails() {
		fields = fieldErrors([]string{"name", "email", "status"}, validator.Errors())
	}
	if roleErr != nil || permissionErr != nil {
		fields["access"] = corehttp.Text(ctx, "access.choose_roles_and_permissions_from_the", nil)
	}
	if len(fields) > 0 {
		return usecases.UserInput{}, &ValidationError{Fields: fields, Old: old}
	}
	input.RoleIDs = roleIDs
	input.PermissionIDs = permissionIDs
	return input, nil
}

// ParseNewPassword validates a replacement password and its confirmation.
func ParseNewPassword(ctx contractshttp.Context) (string, error) {
	validator, err := ctx.Request().Validate(map[string]any{
		"password":              "required|min:8|confirmed",
		"password_confirmation": "required",
	}, passwordMessages(ctx, nil))
	if err != nil {
		return "", err
	}
	password := ctx.Request().Input("password")
	fields := map[string]string{}
	if validator.Fails() {
		fields = fieldErrors([]string{"password", "password_confirmation"}, validator.Errors())
	}
	if len(password) > MaxPasswordBytes {
		fields["password"] = corehttp.Text(ctx, "access.the_password_must_not_exceed_72", nil)
	}
	if len(fields) > 0 {
		return "", &ValidationError{Fields: fields}
	}
	return password, nil
}

// ParseChangePassword validates the account page's own-password form.
func ParseChangePassword(ctx contractshttp.Context) (current, replacement string, err error) {
	if ctx.Request().Input("current_password") == "" {
		replacement, err = ParseNewPassword(ctx)
		fields := map[string]string{"current_password": corehttp.Text(ctx, "access.enter_your_current_password", nil)}
		var validation *ValidationError
		if errors.As(err, &validation) {
			for field, message := range validation.Fields {
				fields[field] = message
			}
		}
		return "", "", &ValidationError{Fields: fields}
	}
	replacement, err = ParseNewPassword(ctx)
	if err != nil {
		return "", "", err
	}
	current = ctx.Request().Input("current_password")
	if len(current) > MaxPasswordBytes {
		return "", "", &ValidationError{Fields: map[string]string{"current_password": corehttp.Text(ctx, "access.the_password_must_not_exceed_72", nil)}}
	}
	return current, replacement, nil
}

// ParseRole validates the role form. The machine name is read only on create.
func ParseRole(ctx contractshttp.Context, creating bool) (usecases.RoleInput, error) {
	rules := map[string]any{
		"display_name": "required|string|max:100",
		"description":  "string|max:255",
	}
	if creating {
		rules["name"] = "required|string|max:100"
	}
	validator, err := ctx.Request().Validate(rules, corehttp.ValidationMessages(ctx, nil))
	if err != nil {
		return usecases.RoleInput{}, err
	}
	input := usecases.RoleInput{
		Name:        strings.ToLower(strings.TrimSpace(ctx.Request().Input("name"))),
		DisplayName: strings.TrimSpace(ctx.Request().Input("display_name")),
		Description: strings.TrimSpace(ctx.Request().Input("description")),
	}
	permissionIDs, permissionValues, permissionErr := IDs(ctx, "permissions")
	old := map[string]any{"name": input.Name, "display_name": input.DisplayName, "description": input.Description, "permissions": permissionValues}
	fields := map[string]string{}
	if validator.Fails() {
		fields = fieldErrors([]string{"name", "display_name", "description"}, validator.Errors())
	}
	if creating && fields["name"] == "" && !validRoleName(input.Name) {
		fields["name"] = corehttp.Text(ctx, "access.use_2_100_lowercase_letters_digits", nil)
	}
	if permissionErr != nil {
		fields["access"] = corehttp.Text(ctx, "access.choose_permissions_from_the_list_provided", nil)
	}
	if len(fields) > 0 {
		return usecases.RoleInput{}, &ValidationError{Fields: fields, Old: old}
	}
	input.PermissionIDs = permissionIDs
	return input, nil
}

func validRoleName(name string) bool {
	if len(name) < 2 || len(name) > 100 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// Bulk actions on selected accounts.
const (
	BulkActivate   = "activate"
	BulkDeactivate = "deactivate"
	BulkAssignRole = "role"
)

// BulkInput is a validated bulk action: an action, its role (for BulkAssignRole)
// and the selected account IDs.
type BulkInput struct {
	Action string
	RoleID uint
	IDs    []uint
}

// ParseBulk reads ids[] and an action value of "activate", "deactivate" or
// "role:<id>". Unknown actions and malformed IDs are rejected.
func ParseBulk(ctx contractshttp.Context) (BulkInput, error) {
	ids, _, err := IDs(ctx, "ids")
	if err != nil {
		return BulkInput{}, err
	}
	action := strings.TrimSpace(ctx.Request().Input("action"))
	input := BulkInput{Action: action, IDs: ids}
	if role, ok := strings.CutPrefix(action, BulkAssignRole+":"); ok {
		id, err := strconv.ParseUint(role, 10, strconv.IntSize)
		if err != nil || id == 0 {
			return BulkInput{}, ErrInvalidID
		}
		input.Action, input.RoleID = BulkAssignRole, uint(id)
		return input, nil
	}
	if action != BulkActivate && action != BulkDeactivate {
		return BulkInput{}, ErrInvalidID
	}
	return input, nil
}
