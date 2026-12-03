package access_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/defender/access"
)

type presetSource map[string][]extension.Contribution

func (s presetSource) Contributions(point string) []extension.Contribution { return s[point] }

func declaredPresets() presetSource {
	src := presetSource{}
	for _, name := range []string{"access.roles.view", "ledger.entries.view", "ledger.entries.manage", "ledger.entries.approve", "ledger.entries.create"} {
		owner, _, _ := strings.Cut(name, ".")
		src[security.Declarations.Name()] = append(src[security.Declarations.Name()], extension.Contribution{
			Owner: owner, Item: security.Permission{Name: name},
		})
	}
	return src
}

func TestRolePresetsMergeOwnersAndIsolateResults(t *testing.T) {
	src := declaredPresets()
	src[access.RolePresets.Name()] = []extension.Contribution{
		{Owner: "access", Item: access.RolePreset{Key: "records_officer", Permissions: []string{"access.roles.view"}}},
		{Owner: "ledger", Item: access.RolePreset{Key: "records_officer", Permissions: []string{"ledger.entries.view"}}},
		{Owner: "ledger", Item: access.RolePreset{Key: "finance_officer", Permissions: []string{"ledger.entries.view", "ledger.entries.manage"}}},
		{Owner: "ledger", Item: access.RolePreset{Key: "approver", Permissions: []string{"ledger.entries.view", "ledger.entries.approve"}}},
	}
	want := []access.RolePreset{
		{Key: "finance_officer", Permissions: []string{"ledger.entries.manage", "ledger.entries.view"}},
		{Key: "records_officer", Permissions: []string{"access.roles.view", "ledger.entries.view"}},
		{Key: "approver", Permissions: []string{"ledger.entries.approve", "ledger.entries.view"}},
	}
	got, err := access.Presets(src)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Presets() = %#v, %v; want %#v", got, err, want)
	}
	got[1].Permissions[0] = "tampered"
	if reloaded, err := access.Presets(src); err != nil || !reflect.DeepEqual(reloaded, want) {
		t.Fatalf("caller mutated registered presets: %#v, %v", reloaded, err)
	}
}

func TestRolePresetsRejectUnsafeOrMissingPermissions(t *testing.T) {
	for _, tt := range []struct {
		name, key   string
		permissions []string
	}{
		{name: "wildcard", key: "cash_desk", permissions: []string{"ledger.entries.*"}},
		{name: "foreign", key: "cash_desk", permissions: []string{"access.roles.view"}},
		{name: "unknown preset", key: "administrator", permissions: []string{"ledger.entries.view"}},
		{name: "approver create", key: "approver", permissions: []string{"ledger.entries.create"}},
		{name: "undeclared", key: "cash_desk", permissions: []string{"ledger.entries.delete"}},
		{name: "manage without view", key: "finance_officer", permissions: []string{"ledger.entries.manage"}},
		{name: "duplicate permission", key: "cash_desk", permissions: []string{"ledger.entries.view", "ledger.entries.view"}},
		{name: "empty preset", key: "cash_desk"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := declaredPresets()
			src[access.RolePresets.Name()] = []extension.Contribution{{Owner: "ledger", Item: access.RolePreset{Key: tt.key, Permissions: tt.permissions}}}
			if got, err := access.Presets(src); err == nil || len(got) != 0 {
				t.Fatalf("accepted unsafe preset: %#v, %v", got, err)
			}
		})
	}
	src := declaredPresets()
	preset := extension.Contribution{Owner: "ledger", Item: access.RolePreset{Key: "cash_desk", Permissions: []string{"ledger.entries.view"}}}
	src[access.RolePresets.Name()] = []extension.Contribution{preset, preset}
	if got, err := access.Presets(src); err == nil || len(got) != 0 {
		t.Fatalf("accepted duplicate owner/preset: %#v, %v", got, err)
	}
}

func TestRolePresetPointKeepsMultiOwnerContributionSemantics(t *testing.T) {
	descriptor := access.RolePresets.Descriptor()
	if descriptor.Name != "access.role_presets" || descriptor.Keys != extension.Unkeyed || descriptor.Err != nil {
		t.Fatalf("role preset point = %#v", descriptor)
	}
	valid := access.RolePreset{Key: "cash_desk", Permissions: []string{"ledger.entries.view"}}
	if err := descriptor.Validate("ledger", valid); err != nil {
		t.Fatalf("valid owner contribution = %v", err)
	}
	if err := descriptor.Validate("access", valid); err == nil {
		t.Fatal("point accepted another owner's permissions")
	}
}

type panicSource struct{ cause error }

func (s panicSource) Contributions(string) []extension.Contribution { panic(s.cause) }

func TestRolePresetsFailClosedForMissingOrFailedSources(t *testing.T) {
	var typedNil presetSource
	for _, src := range []extension.Source{nil, typedNil} {
		if got, err := access.Presets(src); err == nil || len(got) != 0 || errs.KindOf(err) != errs.Unavailable {
			t.Fatalf("missing source = %#v, %v", got, err)
		}
	}
	private := errors.New("private preset source detail")
	got, err := access.Presets(panicSource{cause: private})
	var typed *errs.Error
	if len(got) != 0 || !errors.As(err, &typed) || typed == nil || !errors.Is(err, private) || strings.Contains(err.Error(), "private") {
		t.Fatalf("failed source = %#v, %#v", got, err)
	}
}
