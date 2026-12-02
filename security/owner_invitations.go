package security

import (
	"context"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

var _ corecontracts.TenantOwnerInvitations = (*TenantAccounts)(nil)

func (*TenantAccounts) InvitationsAvailable(ctx context.Context) bool {
	mailer, err := facades.Resolve[corecontracts.Mailer](corecontracts.MailerBinding)
	if err != nil {
		return false
	}
	status, ok := mailer.(corecontracts.MailDeliveryStatus)
	if !ok {
		return false
	}
	ready, err := status.DeliveryConfigured(ctx)
	return err == nil && ready
}

func (a *TenantAccounts) InviteOwner(ctx context.Context, input corecontracts.TenantOwnerInput) (uint, error) {
	if scope.From(ctx).Tenant == 0 {
		return 0, corecontracts.ErrTenantUnavailable
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return 0, err
	}
	urls, err := facades.Resolve[corecontracts.TenantURLs](corecontracts.TenantURLsBinding)
	if err != nil {
		return 0, corecontracts.ErrTenantUnavailable
	}
	links := &usecases.Recovery{Users: users, Passwords: a.Passwords, Tokens: repositories.AccountStore{}, Mail: AccountMail{}, Detach: DetachAccountSend}
	op := usecases.OwnerInvitations{Owners: ownerInvitationStore{a}, Invitations: links, Ready: a.InvitationsAvailable, URL: urls.URL,
		Compose: func(base string) usecases.Compose {
			params := map[string]any{"name": facades.Config().GetString("app.name")}
			return func(token string) (string, string) {
				return corehttp.Text(ctx, "access.mail_invite_subject", params), corehttp.Text(ctx, "access.mail_invite_body", params) + "\n\n" + base + token + "\n\n" + corehttp.Text(ctx, "access.mail_ignore", params)
			}
		},
	}
	return op.Execute(ctx, usecases.OwnerInvitationInput{Name: input.Name, Email: input.Email})
}

type ownerInvitationStore struct{ accounts *TenantAccounts }

func (ownerInvitationStore) Owner(ctx context.Context) (*domain.User, error) {
	return repositories.TenantOwner(ctx)
}
func (s ownerInvitationStore) CreateInvited(ctx context.Context, input usecases.OwnerInvitationInput) (*domain.User, error) {
	if _, _, err := s.accounts.provisionOwner(ctx, corecontracts.TenantOwnerInput{Name: input.Name, Email: input.Email}, true); err != nil {
		return nil, err
	}
	return repositories.TenantOwner(ctx)
}
