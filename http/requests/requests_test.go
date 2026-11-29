package requests

import (
	"testing"

	frameworkvalidation "github.com/goravel/framework/validation"
)

func TestFieldErrorsMovesConfirmedUnderTheConfirmationField(t *testing.T) {
	failed := frameworkvalidation.NewErrors()
	failed.Add("password", "confirmed", "mismatch")
	failed.Add("password", "min", "too short")
	failed.Add("password_confirmation", "required", "required")
	failed.Add("email", "max", "too long")
	failed.Add("email", "email", "not an address")
	failed.Add("status", "in", "choose")
	for range 20 { // Goravel keeps a field's failures in a map: check stability.
		got := fieldErrors([]string{"email", "password", "password_confirmation", "status"}, failed)
		want := map[string]string{"email": "not an address", "password": "too short", "password_confirmation": "mismatch", "status": "choose"}
		if len(got) != len(want) {
			t.Fatalf("fields = %v, want %v", got, want)
		}
		for field, message := range want {
			if got[field] != message {
				t.Fatalf("%s = %q, want %q (all %v)", field, got[field], message, got)
			}
		}
	}
}

func TestFieldErrorsWithOnlyAConfirmationFailure(t *testing.T) {
	failed := frameworkvalidation.NewErrors()
	failed.Add("password", "confirmed", "mismatch")
	got := fieldErrors([]string{"password", "password_confirmation"}, failed)
	if got["password"] != "" || got["password_confirmation"] != "mismatch" {
		t.Fatalf("fields = %v", got)
	}
}
