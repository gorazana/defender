package props

import (
	corehttp "github.com/gorazana/core/http"
)

// UsersPage contains the view model for the Users index page and any open drawer.
type UsersPage struct {
	Register      *corehttp.RegisterView `json:"register,omitempty"`
	PersonColumns []string               `json:"person_columns,omitempty"`
	Rows          []UserRowView          `json:"rows"`
	Total         int64                  `json:"total"`
	Query         UserQueryView          `json:"query"`
	Columns       []UserColumnView       `json:"columns"`
	Pagination    corehttp.Pager         `json:"pagination"`
	Can           UserAbilities          `json:"can"`
	CreateURL     string                 `json:"createUrl"`
	ListURL       string                 `json:"listUrl"`
	ExportURL     string                 `json:"exportUrl"`
	FilterMenu    FilterMenuView         `json:"filterMenu"`
	FilterChips   []FilterChipView       `json:"filterChips"`
	SortMenu      SortMenuView           `json:"sortMenu"`
	BulkRoles     []BulkRoleOption       `json:"bulkRoles"`
	Drawer        *UserDrawer            `json:"drawer,omitempty"`
	CloseURL      string                 `json:"closeUrl"`
	InviteHelpURL string                 `json:"inviteHelpUrl,omitempty"`
	// LinkReveal is the one-time account link just issued (an invitation or
	// a reset), present on the one render after that change only (ADR-23
	// R62.1). It is the only secret a page ever receives.
	LinkReveal *LinkReveal `json:"linkReveal,omitempty"`
	// Invitations are the realm's pending invitations, without their links,
	// for administrators who may renew or withdraw them (ADR-23 R62.4).
	Invitations []PendingInvitationView `json:"invitations,omitempty"`
}

// LinkReveal shows a one-time invitation or reset link once, with the
// account it belongs to and whether it was also emailed.
type LinkReveal struct {
	Name      string `json:"name"`
	Email     string `json:"email"`
	Purpose   string `json:"purpose"` // "invitation" or "reset"
	URL       string `json:"url"`
	ExpiresAt string `json:"expiresAt"`
	Mailed    bool   `json:"mailed"`
}

// PendingInvitationView is one pending invitation (no link: links are only
// shown once, when issued).
type PendingInvitationView struct {
	ID        uint   `json:"id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	IssuedAt  string `json:"issuedAt"`
	ExpiresAt string `json:"expiresAt"`
	// Mailed: the issuing call emailed the link (ADR-23 R64.3 §4).
	Mailed  bool   `json:"mailed"`
	ViewURL string `json:"viewUrl"`
	// NewLinkAction issues a new link (every earlier one stops working);
	// WithdrawAction deletes the invited account. Empty when the viewer may
	// not manage this account.
	NewLinkAction  string `json:"newLinkAction,omitempty"`
	WithdrawAction string `json:"withdrawAction,omitempty"`
}

type UserRowView struct {
	PersonFields map[string]string `json:"person_fields,omitempty"`
	ID           uint              `json:"id"`
	// Key is ID as an exact decimal string; tenant IDs exceed 2^53, so
	// browsers select and submit rows by Key, never by the numeric ID.
	Key          string           `json:"key"`
	Name         string           `json:"name"`
	Email        string           `json:"email"`
	Status       string           `json:"status"`
	Roles        []string         `json:"roles"`
	LastActive   *string          `json:"lastActive"`
	LastActiveAt *string          `json:"lastActiveAt,omitempty"`
	CreatedAt    string           `json:"createdAt"`
	CreatedAtISO string           `json:"createdAtIso"`
	ViewURL      string           `json:"viewUrl"`
	Menu         []UserActionItem `json:"menu"`
	IsSelf       bool             `json:"isSelf"`
}

type UserActionItem struct {
	Label        string            `json:"label"`
	Glyph        string            `json:"glyph,omitempty"`
	HRef         string            `json:"href,omitempty"`
	Action       string            `json:"action,omitempty"`
	Intent       string            `json:"intent,omitempty"`
	Separator    bool              `json:"separator,omitempty"`
	Confirm      string            `json:"confirm,omitempty"`
	ConfirmLabel string            `json:"confirmLabel,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
}

type UserQueryView struct {
	Search  string `json:"search"`
	Status  string `json:"status"`
	RoleID  uint   `json:"roleId"`
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"perPage"`
}

type UserColumnView struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Sort     string `json:"sort,omitempty"`
	Sortable bool   `json:"sortable,omitempty"`
	Active   bool   `json:"active,omitempty"`
	Desc     bool   `json:"desc,omitempty"`
}

type UserAbilities struct {
	Create bool `json:"create"`
	Update bool `json:"update"`
	Delete bool `json:"delete"`
	Bulk   bool `json:"bulk"`
}

type FilterMenuView struct {
	Label  string            `json:"label"`
	Glyph  string            `json:"glyph"`
	Form   string            `json:"form"`
	Count  int               `json:"count"`
	Clear  string            `json:"clear"`
	Groups []FilterGroupView `json:"groups"`
}

type FilterGroupView struct {
	Legend  string             `json:"legend"`
	Name    string             `json:"name"`
	Options []FilterOptionView `json:"options"`
}

type FilterOptionView struct {
	Value    string `json:"value"`
	Label    string `json:"label"`
	Selected bool   `json:"selected"`
}

type FilterChipView struct {
	Label string `json:"label"`
	HRef  string `json:"href"`
}

type SortMenuView struct {
	Label   string          `json:"label"`
	Glyph   string          `json:"glyph"`
	Form    string          `json:"form"`
	Current string          `json:"current"`
	Active  bool            `json:"active"`
	Groups  []SortGroupView `json:"groups"`
}

type SortGroupView struct {
	Legend  string           `json:"legend"`
	Name    string           `json:"name"`
	Options []SortOptionView `json:"options"`
}

type SortOptionView struct {
	Value    string `json:"value"`
	Label    string `json:"label"`
	Selected bool   `json:"selected"`
}

type BulkRoleOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type UserDrawer struct {
	Kind     string        `json:"kind"` // "view" | "create" | "edit"
	Title    string        `json:"title"`
	Subtitle string        `json:"subtitle"`
	CloseURL string        `json:"closeUrl"`
	Details  *UserViewData `json:"view,omitempty"`
	Form     *UserFormData `json:"form,omitempty"`
}

type UserViewData struct {
	ExternalLinksURL  string                `json:"external_links_url,omitempty"`
	ID                uint                  `json:"id"`
	Name              string                `json:"name"`
	Email             string                `json:"email"`
	Status            string                `json:"status"`
	Active            bool                  `json:"active"`
	LastActive        *string               `json:"lastActive"`
	LastActiveAt      *string               `json:"lastActiveAt,omitempty"`
	CreatedAt         string                `json:"createdAt"`
	UpdatedAt         string                `json:"updatedAt"`
	CreatedAtISO      string                `json:"createdAtIso"`
	UpdatedAtISO      string                `json:"updatedAtIso"`
	Roles             []string              `json:"roles"`
	Effective         []PermissionGroupView `json:"effective"`
	DirectPermissions []PermissionItemView  `json:"directPermissions"`
	DirectCount       int                   `json:"directCount"`
	Manageable        bool                  `json:"manageable"`
	CanEdit           bool                  `json:"canEdit"`
	CanChangeStatus   bool                  `json:"canChangeStatus"`
	CanDelete         bool                  `json:"canDelete"`
	EditURL           string                `json:"editUrl"`
	StatusAction      string                `json:"statusAction"`
	DeleteAction      string                `json:"deleteAction"`
	// InviteAction issues a new invitation link for an invited account
	// (shown once); WithdrawAction withdraws the invitation.
	InviteAction   string `json:"inviteAction,omitempty"`
	WithdrawAction string `json:"withdrawAction,omitempty"`
	// ResetLinkAction sends the account a password reset link (shown once);
	// CancelResetAction withdraws its pending reset link.
	ResetLinkAction   string `json:"resetLinkAction,omitempty"`
	CancelResetAction string `json:"cancelResetAction,omitempty"`
	// ResetMailed: the pending reset link was emailed (ADR-23 R64.3 §4);
	// meaningful only with CancelResetAction.
	ResetMailed bool `json:"resetMailed,omitempty"`
	// ResetTwoFactorAction turns off the account's two-step verification.
	ResetTwoFactorAction string `json:"resetTwoFactorAction,omitempty"`
	// Person is the account's person record, when a module keeps people
	// (Directory): a link to it, or the actions to create or link one.
	Person *UserPerson `json:"person,omitempty"`
}

// UserPerson is the person record of an account. Linked accounts have URL
// (empty when the viewer may not open person records); an account without
// one offers CreateAction ("Create person record") and LinkAction with
// SearchURL ("Link to a person", people without an account).
type UserPerson struct {
	Linked       bool   `json:"linked"`
	URL          string `json:"url,omitempty"`
	SearchURL    string `json:"searchUrl,omitempty"`
	LinkAction   string `json:"linkAction,omitempty"`
	CreateAction string `json:"createAction,omitempty"`
}

type UserFormData struct {
	Creating         bool                  `json:"creating"`
	IsSelf           bool                  `json:"isSelf"`
	Name             string                `json:"name"`
	Email            string                `json:"email"`
	Status           string                `json:"status"`
	StatusOptions    []SelectOptionView    `json:"statusOptions"`
	RoleOptions      []RoleOptionView      `json:"roleOptions"`
	PermissionGroups []PermissionGroupView `json:"permissionGroups"`
	Action           string                `json:"action"`
	ReturnURL        string                `json:"returnUrl"`
	// MailReady says whether the invitation link of a new account is also
	// emailed; it is shown once either way.
	MailReady bool `json:"mailReady"`
}

type SelectOptionView struct {
	Value    string `json:"value"`
	Label    string `json:"label"`
	Selected bool   `json:"selected"`
}

type RoleOptionView struct {
	ID uint `json:"id"`
	// Value is ID as an exact decimal string, the value the form submits.
	Value         string `json:"value"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Permissions   int    `json:"permissions"`
	Checked       bool   `json:"checked"`
	Disabled      bool   `json:"disabled"`
	PermissionIDs string `json:"permissionIds"`
}

type PermissionGroupView struct {
	Key         string               `json:"key"`
	Module      string               `json:"module"`
	Selected    int                  `json:"selected"`
	Permissions []PermissionItemView `json:"permissions"`
}

type PermissionItemView struct {
	ID uint `json:"id"`
	// Value is ID as an exact decimal string, the value the form submits.
	Value       string   `json:"value"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Checked     bool     `json:"checked"`
	Disabled    bool     `json:"disabled"`
	Inherited   []string `json:"inherited,omitempty"`
}
