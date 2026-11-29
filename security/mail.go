package security

import (
	"context"

	corehttp "github.com/gorazana/core/http"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
)

// AccountMail sends account emails through the core Mailer (implemented by
// Notifications). Without one the email is not sent and the failure is
// logged, never shown to the requester.
type AccountMail struct{}

var _ contracts.AccountMail = AccountMail{}

func (AccountMail) Send(ctx context.Context, to, subject, text string) error {
	mailer, err := facades.Resolve[corecontracts.Mailer](corecontracts.MailerBinding)
	if err != nil {
		facades.Log().Warning("account email not sent: no mailer is installed")
		return err
	}
	if err := mailer.Send(ctx, to, subject, text); err != nil {
		facades.Log().Error("account email not sent: " + err.Error())
		return err
	}
	return nil
}

// Compose renders an account email in the context's language around a link.
func Compose(ctx context.Context, subject, body, path string) func(token string) (string, string) {
	params := map[string]any{"name": facades.Config().GetString("app.name")}
	return func(token string) (string, string) {
		link := corehttp.AbsoluteURL(ctx, path+token)
		return corehttp.Text(ctx, subject, params), corehttp.Text(ctx, body, params) + "\n\n" + link + "\n\n" + corehttp.Text(ctx, "access.mail_ignore", params)
	}
}

// ResetMail, VerifyMail, ExistingMail and InviteMail are the account emails.
func ResetMail(ctx context.Context) func(string) (string, string) {
	return Compose(ctx, "access.mail_reset_subject", "access.mail_reset_body", "/reset-password/")
}

func VerifyMail(ctx context.Context) func(string) (string, string) {
	return Compose(ctx, "access.mail_verify_subject", "access.mail_verify_body", "/verify-email/")
}

// ExistingMail tells an address owner that someone tried to register it.
func ExistingMail(ctx context.Context) func(string) (string, string) {
	return Compose(ctx, "access.mail_exists_subject", "access.mail_exists_body", "/forgot-password")
}

func InviteMail(ctx context.Context) func(string) (string, string) {
	return Compose(ctx, "access.mail_invite_subject", "access.mail_invite_body", "/invitation/")
}
