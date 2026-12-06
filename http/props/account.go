package props

import "github.com/gorazana/defender/contracts"

// AccountPage deliberately excludes authentication and persistence fields.
type AccountPage struct {
	AvatarURL        string                   `json:"avatar_url,omitempty"`
	AvatarUploadURL  string                   `json:"avatar_upload_url,omitempty"`
	AvatarRemoveURL  string                   `json:"avatar_remove_url,omitempty"`
	Name             string                   `json:"name"`
	Email            string                   `json:"email"`
	MemberSince      string                   `json:"member_since"`
	Roles            []AccountRoleView        `json:"roles"`
	Permissions      []AccountPermissionGroup `json:"permissions"`
	PermissionCount  int                      `json:"permission_count"`
	CanViewDashboard bool                     `json:"can_view_dashboard"`
	DashboardURL     string                   `json:"dashboard_url,omitempty"`
	Security         AccountSecurity          `json:"security"`
}

// AccountSecurity is the account's security overview. Times are RFC 3339
// in UTC, empty when unknown.
type AccountSecurity struct {
	// Optional API capability links; omitted when unavailable or disabled.
	PersonalTokensURL string `json:"personal_tokens_url,omitempty"`
	APIReferenceURL   string `json:"api_reference_url,omitempty"`
	ExternalLinksURL  string `json:"external_links_url,omitempty"`
	EmailVerified     bool   `json:"email_verified"`
	VerificationURL   string `json:"verification_url,omitempty"`
	PasswordChangedAt string `json:"password_changed_at"`
	LastSignInAt      string `json:"last_sign_in_at"`
	// Sessions are the signed-in browsers; History the recent sign-ins.
	Sessions        []AccountSessionView `json:"sessions"`
	History         []AccountSessionView `json:"history"`
	RevokeOthersURL string               `json:"revoke_others_url,omitempty"`
	// TwoFactor is on; TwoFactorRequired means the realm requires it and it
	// is not on yet, so everything else is closed until it is.
	TwoFactor         bool   `json:"two_factor"`
	TwoFactorURL      string `json:"two_factor_url"`
	TwoFactorRequired bool   `json:"two_factor_required"`
}

// TwoFactorPage is the two-step verification wizard and its management.
// Step is "password", "external", "reauthenticate", "scan", "codes" or "manage".
// External/reauthenticate are initial external-only setup states. Required means the
// policy applies to this person (it cannot be turned off). QR rows are "1"
// (dark) and "0" modules; Codes are shown once.
type TwoFactorPage struct {
	Step          string                   `json:"step"`
	SignInOptions []contracts.SignInOption `json:"sign_in_options,omitempty"`
	Required      bool                     `json:"required"`
	QR            []string                 `json:"qr"`
	Secret        string                   `json:"secret"`
	Codes         []string                 `json:"codes"`
	CodesLeft     int                      `json:"codes_left"`
}

// TwoFactorChallengePage is the second sign-in step.
type TwoFactorChallengePage struct {
	Action string `json:"action"`
}

// AccountSessionView is one signed-in browser or past sign-in. Times are
// RFC 3339 in UTC; Ended is the reason a session ended, empty while open.
type AccountSessionView struct {
	ID         string `json:"id"`
	Device     string `json:"device"`
	Address    string `json:"address"`
	StartedAt  string `json:"started_at"`
	LastSeenAt string `json:"last_seen_at"`
	EndedAt    string `json:"ended_at,omitempty"`
	Ended      string `json:"ended,omitempty"`
	Current    bool   `json:"current"`
	RevokeURL  string `json:"revoke_url,omitempty"`
}
type AccountRoleView struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}
type AccountPermissionGroup struct {
	Module      string                  `json:"module"`
	Permissions []AccountPermissionView `json:"permissions"`
}
type AccountPermissionView struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}
