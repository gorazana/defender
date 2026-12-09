package documents

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
)

// ADR-23 R59.8.4: the read source authorises the actor already in scope;
// a ReadActor naming another account is denied without asking authz.
func TestReadSourceAuthorisesOnlyTheActorInScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tenant scope.TenantID
		actor  scope.Actor
		read   uint
		asked  bool
	}{
		{"user in scope", 1, scope.Actor{Kind: scope.User, ID: 5}, 5, true},
		{"another account", 1, scope.Actor{Kind: scope.User, ID: 5}, 6, false},
		{"anonymous", 1, scope.Actor{}, 5, false},
		{"support without an account", 1, scope.Actor{Kind: scope.Support, ID: 7}, 0, true},
		{"support naming its operator id", 1, scope.Actor{Kind: scope.Support, ID: 7}, 7, false},
		{"installation", 0, scope.Actor{Kind: scope.User, ID: 5}, 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := false
			var askedAs scope.Actor
			s := &Accounts{Allows: func(ctx context.Context, permission string) (bool, error) {
				asked, askedAs = true, scope.From(ctx).Actor
				return false, nil
			}}
			ctx := scope.WithActor(scope.WithTenant(context.Background(), tc.tenant), tc.actor)
			err := s.allows(ctx, corecontracts.ReadActor{UserID: tc.read}, "access.users.view")
			if !errors.Is(err, corecontracts.ErrReadAccessDenied) || asked != tc.asked {
				t.Fatalf("err = %v, asked = %v", err, asked)
			}
			if asked && askedAs != tc.actor {
				t.Fatalf("authz asked as %+v, want %+v", askedAs, tc.actor)
			}
		})
	}
}

// ADR-23 R59.8.4: no file of Defender's read-source package calls
// kernel/scope.WithActor.
func TestReadSourceNeverSubstitutesTheActor(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		name := ""
		for _, spec := range parsed.Imports {
			if path, _ := strconv.Unquote(spec.Path.Value); path == "github.com/gorazana/core/kernel/scope" {
				name = "scope"
				if spec.Name != nil {
					name = spec.Name.Name
				}
			}
		}
		if name == "" {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), name+".WithActor(") {
			t.Errorf("%s calls %s.WithActor", file, name)
		}
	}
}
