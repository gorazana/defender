package props

import corehttp "github.com/gorazana/core/http"

// RolesPage is the Inertia page model for the roles index.
type RolesPage struct {
	Rows        []RoleRowView    `json:"rows"`
	Total       int              `json:"total"`
	Shown       int              `json:"shown"`
	Assigned    int              `json:"assigned"`
	Query       RoleQueryView    `json:"query"`
	Can         RoleAbilities    `json:"can"`
	FilterMenu  FilterMenuView   `json:"filter_menu"`
	SortMenu    SortMenuView     `json:"sort_menu"`
	FilterChips []FilterChipView `json:"filter_chips"`
	Columns     []RoleColumnView `json:"columns"`
	ExportURL   string           `json:"export_url"`
	Pagination  corehttp.Pager   `json:"pagination"`
	CreateURL   string           `json:"create_url"`
	ListURL     string           `json:"list_url"`
	CloseURL    string           `json:"close_url"`
	Drawer      *RoleDrawer      `json:"drawer,omitempty"`
}

// RoleRowView is a single role in the directory table.
type RoleRowView struct {
	ID uint `json:"id"`
	// Key is ID as an exact decimal string used for selection and bulk ids.
	Key         string           `json:"key"`
	Name        string           `json:"name"`
	Slug        string           `json:"slug"`
	Description string           `json:"description"`
	Users       int64            `json:"users"`
	Permissions int              `json:"permissions"`
	Modules     []string         `json:"modules"`
	ViewURL     string           `json:"view_url"`
	Menu        []UserActionItem `json:"menu"`
}

// RoleQueryView contains the active filters and sort.
type RoleQueryView struct {
	Search     string `json:"search"`
	Usage      string `json:"usage"`
	Module     string `json:"module"`
	Permission string `json:"permission"`
	Sort       string `json:"sort"`
}

// RoleAbilities represents the user's permissions on roles.
type RoleAbilities struct {
	Create bool `json:"create"`
	Update bool `json:"update"`
	Delete bool `json:"delete"`
	Bulk   bool `json:"bulk"`
}

// RoleColumnView describes a customizable column in the roles table.
type RoleColumnView struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// RoleMemberView is a member assigned to a role.
type RoleMemberView struct {
	ID    uint   `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	// ViewURL is built on the server so large IDs never pass through a JS number.
	ViewURL string `json:"view_url"`
}

// RoleViewData contains the details for the role view drawer.
type RoleViewData struct {
	ID              uint                  `json:"id"`
	Name            string                `json:"name"`
	Slug            string                `json:"slug"`
	Description     string                `json:"description"`
	MemberTotal     int64                 `json:"member_total"`
	PermissionTotal int                   `json:"permission_total"`
	UpdatedAt       string                `json:"updated_at"`
	Members         []RoleMemberView      `json:"members"`
	MoreMembers     bool                  `json:"more_members"`
	MembersLink     string                `json:"members_link"`
	Manageable      bool                  `json:"manageable"`
	CanEdit         bool                  `json:"can_edit"`
	CanDelete       bool                  `json:"can_delete"`
	EditURL         string                `json:"edit_url"`
	DeleteAction    string                `json:"delete_action"`
	Grouped         []PermissionGroupView `json:"grouped"`
}

// RoleFormData holds the fields for role create or edit.
type RoleFormData struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	Permissions []uint `json:"permissions"`
	// Labels change only the initial presentation of known defaults. The form
	// submits the stored fields above until the reader edits that field.
	DisplayNameLabel string `json:"display_name_label,omitempty"`
	DescriptionLabel string `json:"description_label,omitempty"`
	// PermissionValues mirrors Permissions as exact decimal strings; the form
	// seeds its submitted selection from these.
	PermissionValues []string `json:"permission_values"`
}

// RolePresetView is a fully grantable starting point, not a stored role.
type RolePresetView struct {
	Key              string   `json:"key"`
	Label            string   `json:"label"`
	PermissionValues []string `json:"permission_values"`
}

// RoleDrawer holds either the view drawer or form drawer data.
type RoleDrawer struct {
	Kind             string                `json:"kind"` // "view" | "form"
	Title            string                `json:"title"`
	Subtitle         string                `json:"subtitle"`
	CloseURL         string                `json:"close_url"`
	ReturnURL        string                `json:"return_url,omitempty"`
	Action           string                `json:"action,omitempty"`
	Creating         bool                  `json:"creating,omitempty"`
	Role             *RoleViewData         `json:"role,omitempty"`
	Form             *RoleFormData         `json:"form,omitempty"`
	PermissionGroups []PermissionGroupView `json:"permission_groups,omitempty"`
	Presets          []RolePresetView      `json:"presets,omitempty"`
}
