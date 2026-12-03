package providers

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/contracts/search"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/kernel/subject"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/labels"
)

const (
	// UsersSearchName identifies the account search provider.
	UsersSearchName = "access.users"
	// TenantAccountKind and InstallationAccountKind have separate ID spaces.
	TenantAccountKind       = "access.tenant_account"
	InstallationAccountKind = "access.installation_account"
)

func registerSearch(app foundation.Application) {
	r := module.For(app, "access")
	search.Providers.Add(r, usersSearch(app))
	subject.Types.Add(r, accountSubject(app, TenantAccountKind), accountSubject(app, InstallationAccountKind))
}

// searchDirectory returns the realm's account directory: the tenant's own
// members on a tenant host, the installation's accounts otherwise.
func searchDirectory(app foundation.Application, ctx context.Context) (contracts.UserDirectory, error) {
	if scope.From(ctx).Tenant != 0 {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		return users, err
	}
	return resolveIntegration[contracts.UserDirectory](app, contracts.UserDirectoryBinding)
}

// usersSearch offers the account-list fields through the final search point.
// Search consumers apply Permission; subject summaries apply the same Gate.
func usersSearch(app foundation.Application) search.Provider {
	return search.Provider{
		Name: UsersSearchName, Kinds: []string{TenantAccountKind, InstallationAccountKind}, Permission: "access.users.view",
		Search: func(ctx context.Context, query search.Query) ([]search.Hit, error) {
			users, err := searchDirectory(app, ctx)
			if err != nil {
				return nil, err
			}
			page, err := users.Search(ctx, contracts.UserQuery{Search: query.Text, Sort: contracts.SortName, Page: 1, PerPage: query.Limit})
			if err != nil {
				return nil, err
			}
			hits := make([]search.Hit, 0, len(page.Users))
			for _, u := range page.Users {
				state := "access.status_active"
				if !u.Active() {
					state = "access.inactive"
				}
				roles := make([]string, 0, len(u.Roles))
				for _, r := range u.Roles {
					name := labels.RoleName(ctx, r.Name, r.DisplayName)
					if name == "" {
						name = r.Name
					}
					roles = append(roles, name)
				}
				values := []string{u.Email, state, strings.Join(roles, ", ")}
				detail := make([]string, 0, len(values))
				for _, value := range values {
					if value != "" {
						detail = append(detail, value)
					}
				}
				hits = append(hits, search.Hit{Subject: accountRef(ctx, u.ID), Label: u.Name, Detail: strings.Join(detail, " · ")})
			}
			return hits, nil
		},
	}
}

func accountRef(ctx context.Context, id uint) subject.Ref {
	return subject.New(ctx, "access", strings.TrimPrefix(accountKind(ctx), "access."), strconv.FormatUint(uint64(id), 10))
}

func accountKind(ctx context.Context) string {
	if scope.From(ctx).Tenant != 0 {
		return TenantAccountKind
	}
	return InstallationAccountKind
}

func accountSubject(app foundation.Application, kind string) subject.Type {
	return subject.Type{
		Kind: kind, Label: "access.user",
		Resolve: func(ctx context.Context, ids []string) ([]subject.Summary, error) {
			if accountKind(ctx) != kind {
				return nil, nil
			}
			accountIDs := make([]uint, 0, len(ids))
			for _, id := range ids {
				if parsed, ok := accountID(id); ok {
					accountIDs = append(accountIDs, parsed)
				}
			}
			if len(accountIDs) == 0 {
				return nil, nil
			}
			users, err := searchDirectory(app, ctx)
			if err != nil {
				return nil, err
			}
			accounts, err := users.GetMany(ctx, accountIDs)
			if err != nil {
				return nil, err
			}
			summaries := make([]subject.Summary, 0, len(accounts))
			for _, account := range accounts {
				summaries = append(summaries, subject.Summary{Ref: accountRef(ctx, account.ID), Label: account.Name, URL: fmt.Sprintf("/admin/users/%d", account.ID), Exists: true})
			}
			return summaries, nil
		},
		CanView: func(ctx context.Context, ref subject.Ref) (bool, error) {
			current := scope.From(ctx)
			if ref.Kind() != kind || ref.Tenant != current.Tenant || accountKind(ctx) != kind || current.Actor.ID == 0 {
				return false, nil
			}
			if _, ok := accountID(ref.ID); !ok {
				return false, nil
			}
			if err := ctx.Err(); err != nil {
				return false, accountRequestError(err)
			}
			if err := coredatabase.FailuresFrom(ctx).Err(); err != nil {
				return false, accountRequestError(err)
			}
			registry, err := module.Of(app)
			if err != nil {
				return false, err
			}
			if err := registry.Err(); err != nil {
				return false, errs.Wrap(err, errs.Unavailable, "core.modules.unavailable")
			}
			if !registry.Enabled(ctx, "access") {
				return false, nil
			}
			gate, err := resolveIntegration[contractsaccess.Gate](app, binding.Gate)
			if err != nil {
				return false, err
			}
			allowed := gate.WithContext(ctx).Allows("access.users.view", nil)
			if err := ctx.Err(); err != nil {
				return false, accountRequestError(err)
			}
			if err := coredatabase.FailuresFrom(ctx).Err(); err != nil {
				return false, accountRequestError(err)
			}
			return allowed, nil
		},
	}
}

func accountRequestError(err error) *errs.Error {
	if typed, ok := err.(*errs.Error); ok && typed != nil {
		return typed
	}
	return errs.Wrap(err, errs.KindOf(err), errs.CodeOf(err))
}

func accountID(id string) (uint, bool) {
	parsed, err := strconv.ParseUint(id, 10, strconv.IntSize)
	return uint(parsed), err == nil && parsed != 0 && strconv.FormatUint(parsed, 10) == id
}
