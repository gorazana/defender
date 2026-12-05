package providers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/testing/fakes"
)

type privacyLinksFixture struct {
	corecontracts.AccountPersonLinks
	unlink func(context.Context, uint, uint) error
}

func (f *privacyLinksFixture) UnlinkAccount(ctx context.Context, account, actor uint) error {
	return f.unlink(ctx, account, actor)
}

func TestPersonalDataUnlinkUsesOwningApplicationAndOriginalArguments(t *testing.T) {
	first, second := fakes.App(t), fakes.App(t)
	ctx := t.Context()
	firstCalls, secondCalls := 0, 0
	first.Instance(corecontracts.AccountPersonLinksBinding, &privacyLinksFixture{unlink: func(got context.Context, account, actor uint) error {
		firstCalls++
		if got != ctx || account != 41 || actor != 0 {
			t.Fatal("first application's unlink arguments changed")
		}
		return nil
	}})
	second.Instance(corecontracts.AccountPersonLinksBinding, &privacyLinksFixture{unlink: func(got context.Context, account, actor uint) error {
		secondCalls++
		if got != ctx || account != 42 || actor != 0 {
			t.Fatal("second application's unlink arguments changed")
		}
		return nil
	}})
	if err := unlinkAccountPerson(first, ctx, 41); err != nil {
		t.Fatal(err)
	}
	if err := unlinkAccountPerson(second, ctx, 42); err != nil {
		t.Fatal(err)
	}
	if firstCalls != 1 || secondCalls != 1 {
		t.Fatalf("unlink crossed application containers: %d, %d", firstCalls, secondCalls)
	}
}

func TestPersonalDataUnlinkAllowsOnlyExactBindingAbsence(t *testing.T) {
	if err := unlinkAccountPerson(fakes.App(t), t.Context(), 41); err != nil {
		t.Fatalf("absent optional account-person links: %v", err)
	}
	for _, name := range []string{"nil application", "wrong type", "typed nil", "factory error", "factory panic", "missing dependency", "declared binding returns missing", "unlink error", "unlink panic"} {
		t.Run(name, func(t *testing.T) {
			app := fakes.App(t)
			private := errors.New("synthetic private person-link credential")
			var cause error
			switch name {
			case "nil application":
				app = nil
			case "wrong type":
				app.Instance(corecontracts.AccountPersonLinksBinding, "synthetic private person-link credential")
			case "typed nil":
				var service *privacyLinksFixture
				app.Instance(corecontracts.AccountPersonLinksBinding, service)
			case "factory error":
				cause = private
				app.Bind(corecontracts.AccountPersonLinksBinding, func(foundation.Application) (any, error) { return nil, private })
			case "factory panic":
				cause = private
				app.Bind(corecontracts.AccountPersonLinksBinding, func(foundation.Application) (any, error) { panic(private) })
			case "missing dependency":
				cause = &frameworkfoundation.BindingNotFoundError{Key: "example.dependency"}
				app.Bind(corecontracts.AccountPersonLinksBinding, func(foundation.Application) (any, error) { return nil, cause })
			case "declared binding returns missing":
				cause = &frameworkfoundation.BindingNotFoundError{Key: corecontracts.AccountPersonLinksBinding}
				app.Bind(corecontracts.AccountPersonLinksBinding, func(foundation.Application) (any, error) { return nil, cause })
			case "unlink error":
				cause = private
				app.Instance(corecontracts.AccountPersonLinksBinding, &privacyLinksFixture{unlink: func(context.Context, uint, uint) error { return private }})
			case "unlink panic":
				cause = private
				app.Instance(corecontracts.AccountPersonLinksBinding, &privacyLinksFixture{unlink: func(context.Context, uint, uint) error { panic(private) }})
			}
			err := unlinkAccountPerson(app, t.Context(), 41)
			var typed *errs.Error
			wantKind, wantCode := errs.Unavailable, "access.integration.unavailable"
			if name == "unlink error" {
				wantKind, wantCode = errs.Internal, ""
			}
			if !errors.As(err, &typed) || typed.Kind != wantKind || errs.CodeOf(err) != wantCode {
				t.Fatalf("broken optional account-person links accepted: %T", err)
			}
			if strings.Contains(err.Error(), "credential") {
				t.Fatal("person-link failure exposed private details")
			}
			if cause != nil && !errors.Is(err, cause) {
				t.Fatal("person-link failure lost its private cause")
			}
		})
	}
}

func TestPersonalDataUnlinkPreservesOperationErrorClassification(t *testing.T) {
	private := errors.New("synthetic private person-link credential")
	conflict := errs.Wrap(private, errs.Conflict, "directory.account_links.conflict")
	conflict.Message = "directory.account_links.conflict"
	conflict.Params = map[string]string{"operation": "unlink"}
	for _, tc := range []struct {
		name    string
		failure error
		cause   error
		kind    errs.Kind
	}{
		{"conflict", conflict, private, errs.Conflict},
		{"cancelled", context.Canceled, context.Canceled, errs.Timeout},
		{"deadline", context.DeadlineExceeded, context.DeadlineExceeded, errs.Timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := fakes.App(t)
			app.Instance(corecontracts.AccountPersonLinksBinding, &privacyLinksFixture{unlink: func(context.Context, uint, uint) error { return tc.failure }})
			err := unlinkAccountPerson(app, t.Context(), 41)
			if errs.KindOf(err) != tc.kind || !errors.Is(err, tc.cause) {
				t.Fatalf("operation classification or cause changed: %v", err)
			}
			if tc.name == "conflict" && err != conflict {
				t.Fatal("typed operation error metadata was replaced")
			}
			if strings.Contains(err.Error(), "credential") {
				t.Fatal("operation error exposed private details")
			}
		})
	}
}
