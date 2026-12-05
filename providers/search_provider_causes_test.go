package providers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	frameworkaccess "github.com/goravel/framework/auth/access"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	"github.com/goravel/framework/contracts/binding"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/kernel/subject"
	"github.com/gorazana/core/subjects"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
)

func TestAccountSubjectWrappedRequestFailuresKeepTheCompleteCause(t *testing.T) {
	for _, duringGate := range []bool{false, true} {
		t.Run(fmt.Sprintf("during_gate=%t", duringGate), func(t *testing.T) {
			app := fakes.App(t)
			directory := &searchPlatformDirectory{}
			app.Instance(contracts.UserDirectoryBinding, directory)
			ctx := scope.WithActor(t.Context(), scope.Actor{ID: 41, Kind: scope.User})
			ctx, failures := coredatabase.WithRequestFailures(ctx)
			cause := errors.New("private account store detail")
			unavailable := errs.Wrap(cause, errs.Unavailable, "access.permissions.unavailable")
			original := fmt.Errorf("private permission wrapper: %w", unavailable)
			if !duringGate {
				failures.Mark(original)
			}
			checked := 0
			gate := frameworkaccess.NewGate(t.Context())
			gate.Define("access.users.view", func(context.Context, map[string]any) contractsaccess.Response {
				checked++
				failures.Mark(original)
				return frameworkaccess.NewAllowResponse()
			})
			app.Instance(binding.Gate, gate)
			bindSearch(t, app)
			registry, err := subjects.Of(app)
			if err != nil {
				t.Fatal(err)
			}
			summaries, err := registry.Describe(ctx, subject.Ref{Module: "access", Type: "installation_account", ID: "11"})
			wantGate := 0
			if duringGate {
				wantGate = 1
			}
			if len(summaries) != 0 || err == nil || directory.gets != 0 || directory.searches != 0 || checked != wantGate {
				t.Fatalf("failed lookup returned accounts: %+v, %v, Gate %d, gets %d, searches %d", summaries, err, checked, directory.gets, directory.searches)
			}
			if _, typed := err.(*errs.Error); !typed {
				t.Fatalf("runtime failure is untyped: %T", err)
			}
			if !errors.Is(err, original) || !errors.Is(err, unavailable) || !errors.Is(err, cause) {
				t.Fatalf("request failure lost an original cause: %v", err)
			}
			if errs.KindOf(err) != errs.Unavailable || errs.CodeOf(err) != "access.permissions.unavailable" {
				t.Fatalf("request failure classification changed: %v", err)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatalf("request failure exposed private wrapper or cause text: %v", err)
			}
		})
	}
}
