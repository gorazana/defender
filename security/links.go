package security

import (
	"context"
	"strconv"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/internal/realm"
	"github.com/gorazana/defender/usecases"
)

// Links is Defender's usecases.Links: where a realm's invitation and reset
// links point and how they are mailed (ADR-23 R62.1, R62.2).
type Links struct {
	// Mailing overrides MailReady (tests).
	Mailing func(ctx context.Context) bool
	// Resolve overrides the address resolution (tests).
	Resolve func(ctx context.Context, purpose string) (string, error)
}

var _ usecases.Links = Links{}

// linkPath is the page that redeems purpose's link.
func linkPath(purpose string) string {
	if purpose == contracts.TokenInvite {
		return "/invitation/"
	}
	return "/reset-password/"
}

// noAddress: no host is known for the realm's links.
func noAddress(err error) error {
	if err == nil {
		return errs.New(errs.Unavailable, "access.link.no_address", "access.access_unavailable")
	}
	return errs.Wrap(err, errs.Unavailable, "access.link.no_address")
}

// Base is the link prefix on the realm's own host: the installation's
// address in installation scope; in a tenant, its canonical host through
// Tenancy's tenancy.urls. Without a tenancy provider (core's default
// tenants, ADR-23 R63.1) every host reaches the one tenant, so its links
// use the request's host as the installation's do. A tenant of a tenancy
// provider without tenancy.urls, or whose address cannot be resolved, has no
// address: errs.Unavailable access.link.no_address, before anything is
// written.
func (l Links) Base(ctx context.Context, purpose string) (string, error) {
	if l.Resolve != nil {
		return l.Resolve(ctx, purpose)
	}
	path := linkPath(purpose)
	if scope.From(ctx).Tenant == 0 {
		return corehttp.AbsoluteURL(ctx, path), nil
	}
	urls, err := facades.Resolve[tenantURLs](tenantURLsBinding)
	if err != nil || urls == nil {
		served, servedErr := realm.InstallationServed(facades.App())
		if servedErr != nil {
			return "", servedErr
		}
		if served {
			return "", noAddress(err)
		}
		return corehttp.AbsoluteURL(ctx, path), nil
	}
	base, err := urls.URL(ctx, path)
	if err != nil || base == "" {
		return "", noAddress(err)
	}
	return base, nil
}

// Mail renders purpose's email around link in the reader's language.
func (Links) Mail(ctx context.Context, purpose, link string) (string, string) {
	params := map[string]any{"name": facades.Config().GetString("app.name")}
	subject, body := "access.mail_reset_subject", "access.mail_reset_body"
	if purpose == contracts.TokenInvite {
		subject, body = "access.mail_invite_subject", "access.mail_invite_body"
	}
	return corehttp.Text(ctx, subject, params), corehttp.Text(ctx, body, params) + "\n\n" + link + "\n\n" + corehttp.Text(ctx, "access.mail_ignore", params)
}

// Ready is MailReady unless overridden.
func (l Links) Ready(ctx context.Context) bool {
	if l.Mailing != nil {
		return l.Mailing(ctx)
	}
	return MailReady(ctx)
}

// tenantURLsBinding resolves Tenancy's optional tenancy.urls capability.
const tenantURLsBinding = "tenancy.urls"

// tenantURLs is the part of tenancy.urls Defender uses (the consumer owns
// the interface): an absolute URL on the primary domain of the tenant in
// ctx's scope.
type tenantURLs interface {
	URL(ctx context.Context, path string) (string, error)
}

// AuditLink records a link event in the realm of the account concerned
// (ADR-23 R62.5): who, for whom, the purpose, the expiry and whether it was
// mailed; never the token, its hash, the URL or a password.
func AuditLink(ctx context.Context, event usecases.LinkEvent) {
	if event.User == nil {
		return
	}
	metadata := map[string]string{"purpose": string(LinkPurpose(event.Purpose))}
	if !event.Expires.IsZero() {
		metadata["expires_at"] = event.Expires.UTC().Format(time.RFC3339)
	}
	if event.Action == "issued" {
		metadata["mailed"] = strconv.FormatBool(event.Mailed)
	}
	if event.Entry != "" {
		metadata["entry"] = event.Entry
	}
	if event.SessionsEnded {
		metadata["sessions_ended"] = "true"
	}
	subject := strconv.FormatUint(uint64(event.User.ID), 10)
	corehttp.Audit(ctx, corecontracts.AuditEvent{Type: "access.link." + event.Action, Module: "access", Action: "link." + event.Action,
		Outcome: corecontracts.AuditSuccess, SubjectKind: "user", SubjectID: subject, SubjectLabel: event.User.Name, Metadata: metadata})
	// A withdrawn invitation deletes the invited account (R62.5).
	if event.Action == "revoked" && event.Purpose == contracts.TokenInvite {
		corehttp.Audit(ctx, corecontracts.AuditEvent{Type: "access.user.deleted", Module: "access", Action: "user.deleted",
			Outcome: corecontracts.AuditSuccess, SubjectKind: "user", SubjectID: subject, SubjectLabel: event.User.Name,
			Metadata: map[string]string{"reason": "invitation_withdrawn"}})
	}
}
