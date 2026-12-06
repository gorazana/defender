package props

import "github.com/gorazana/defender/contracts"

// AuthPage identifies the public form; safe old input/errors are shared props.
type AuthPage struct {
	SignInOptions       []contracts.SignInOption `json:"sign_in_options,omitempty"`
	RegistrationEnabled bool                     `json:"registrationEnabled"`
	Registration        bool                     `json:"registration"`
}

// RecoveryPage is the forgotten-password and new-password forms. Valid is
// false when a reset link can no longer be used.
type RecoveryPage struct {
	Action string `json:"action"`
	Valid  bool   `json:"valid"`
	// Name and Email identify the invited account on the invitation page.
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}
