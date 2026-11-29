package props

import corehttp "github.com/gorazana/core/http"

// PermissionsPage exposes only catalogue presentation data, never persistence records.
type PermissionsPage struct {
	Rows        []PermissionRowView    `json:"rows"`
	Total       int                    `json:"total"`
	Shown       int                    `json:"shown"`
	Query       PermissionQueryView    `json:"query"`
	FilterMenu  FilterMenuView         `json:"filter_menu"`
	SortMenu    SortMenuView           `json:"sort_menu"`
	FilterChips []FilterChipView       `json:"filter_chips"`
	Columns     []PermissionColumnView `json:"columns"`
	ExportURL   string                 `json:"export_url"`
	ListURL     string                 `json:"list_url"`
	Pagination  corehttp.Pager         `json:"pagination"`
}
type PermissionRowView struct {
	ID uint `json:"id"`
	// Key is ID as an exact decimal string used for selection and export ids.
	Key         string           `json:"key"`
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Module      string           `json:"module"`
	Roles       []string         `json:"roles"`
	DirectUsers int64            `json:"direct_users"`
	Menu        []UserActionItem `json:"menu"`
}
type PermissionQueryView struct {
	Search  string `json:"search"`
	Module  string `json:"module"`
	Usage   string `json:"usage"`
	Sort    string `json:"sort"`
	PerPage int    `json:"per_page"`
}
type PermissionColumnView struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	SortURL string `json:"sort_url"`
}
