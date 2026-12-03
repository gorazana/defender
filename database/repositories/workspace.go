package repositories

import (
	"context"
	"errors"
	"strconv"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/labels"
)

// WorkspaceActors adapts auth users to the core workspace shell identity.
type WorkspaceActors struct{ users contracts.UserDirectory }

var _ corecontracts.WorkspaceActors = (*WorkspaceActors)(nil)

func NewWorkspaceActors(users contracts.UserDirectory) *WorkspaceActors {
	return &WorkspaceActors{users: users}
}

// Find returns nil without an error when the session's user no longer exists.
func (a *WorkspaceActors) Find(ctx context.Context, userID uint) (*corecontracts.WorkspaceActor, error) {
	users, err := workspaceUsers(ctx, a.users)
	if err != nil {
		return nil, err
	}
	user, err := users.Get(ctx, userID)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// A deactivated account is treated like a signed-out session.
	if !user.Active() {
		return nil, nil
	}
	actor := &corecontracts.WorkspaceActor{ID: user.ID, Name: user.Name, Email: user.Email}
	if user.AvatarVersion != "" {
		registry, err := module.Of(facades.App())
		if err != nil {
			return nil, err
		}
		route, err := registry.NamedRoute("access.account_avatar.show")
		if err != nil {
			return nil, err
		}
		actor.AvatarURL, err = route.Build(module.Params{"version": user.AvatarVersion}, nil)
		if err != nil {
			return nil, err
		}
	}
	for _, role := range user.Roles {
		// The shell receives display labels; the role's stored values stay raw.
		name := labels.RoleName(ctx, role.Name, role.DisplayName)
		if name == "" {
			name = role.Name
		}
		actor.Roles = append(actor.Roles, name)
	}
	return actor, nil
}

// FindByEmail returns the active account with this address, or nil.
func (a *WorkspaceActors) FindByEmail(ctx context.Context, email string) (*corecontracts.WorkspaceActor, error) {
	users, err := workspaceUsers(ctx, a.users)
	if err != nil {
		return nil, err
	}
	page, err := users.Search(ctx, contracts.UserQuery{Search: strings.ToLower(strings.TrimSpace(email)), Page: 1, PerPage: 5})
	if err != nil {
		return nil, err
	}
	for _, user := range page.Users {
		if strings.EqualFold(user.Email, strings.TrimSpace(email)) {
			return a.Find(ctx, user.ID)
		}
	}
	return nil, nil
}

// InsightText renders a catalogue key with parameters in the request's
// language (the provider passes core/http.Text).
type InsightText func(ctx context.Context, key string, params map[string]any) string

func (t InsightText) render(ctx context.Context, key string, params map[string]any) string {
	if t == nil {
		return key
	}
	return t(ctx, key, params)
}

// UserInsights reports account totals and recently created accounts. Labels
// are catalogue keys; text with parameters is rendered through Text.
type UserInsights struct {
	users contracts.UserDirectory
	text  InsightText
}

func NewUserInsights(users contracts.UserDirectory, text InsightText) *UserInsights {
	return &UserInsights{users: users, text: text}
}

func (i *UserInsights) Metrics(ctx context.Context) ([]corecontracts.WorkspaceMetric, error) {
	users, err := workspaceUsers(ctx, i.users)
	if err != nil {
		return nil, err
	}
	total, err := users.Count(ctx)
	if err != nil {
		return nil, err
	}
	active, err := users.Search(ctx, contracts.UserQuery{Status: domain.StatusActive, Page: 1, PerPage: 1})
	if err != nil {
		return nil, err
	}
	inactive := total - active.Total
	return []corecontracts.WorkspaceMetric{
		{Label: "access.insight_user_accounts", Value: strconv.FormatInt(total, 10), Hint: "access.insight_user_accounts_hint", Icon: "members", Href: "/admin/users", Order: 10},
		{Label: "access.insight_active_accounts", Value: strconv.FormatInt(active.Total, 10), Hint: i.text.render(ctx, "access.insight_deactivated", map[string]any{"count": inactive}), Icon: "verify", Href: "/admin/users?status=active", Order: 11},
	}, nil
}

func (i *UserInsights) Updates(ctx context.Context, limit int) ([]corecontracts.WorkspaceUpdate, error) {
	directory, err := workspaceUsers(ctx, i.users)
	if err != nil {
		return nil, err
	}
	users, err := directory.Recent(ctx, limit)
	if err != nil {
		return nil, err
	}
	updates := make([]corecontracts.WorkspaceUpdate, 0, len(users))
	for _, user := range users {
		updates = append(updates, corecontracts.WorkspaceUpdate{
			Title: i.text.render(ctx, "access.insight_new_account", map[string]any{"name": user.Name}),
			Meta:  "access.users",
			Icon:  "onboarding",
			Href:  "/admin/users/" + strconv.FormatUint(uint64(user.ID), 10),
			At:    user.CreatedAt,
		})
	}
	return updates, nil
}

// CountInsight reports one catalogue total, such as roles or permissions.
// Label is a catalogue key.
type CountInsight struct {
	Label string
	Icon  string
	Href  string
	Order int
	Count func(context.Context) (int64, error)
}

func (c CountInsight) Metrics(ctx context.Context) ([]corecontracts.WorkspaceMetric, error) {
	total, err := c.Count(ctx)
	if err != nil {
		return nil, err
	}
	return []corecontracts.WorkspaceMetric{{Label: c.Label, Value: strconv.FormatInt(total, 10), Icon: c.Icon, Href: c.Href, Order: c.Order}}, nil
}

func (CountInsight) Updates(context.Context, int) ([]corecontracts.WorkspaceUpdate, error) {
	return nil, nil
}

func workspaceUsers(ctx context.Context, landlord contracts.UserDirectory) (contracts.UserDirectory, error) {
	if scope.From(ctx).Tenant == 0 {
		return landlord, nil
	}
	users, _, _, _, err := NewMemberRepositories(ctx)
	return users, err
}
