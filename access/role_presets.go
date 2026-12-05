// Package access declares cross-module contributions consumed by Defender.
package access

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/extension"
)

// RolePreset suggests explicit permissions for a role the organisation owns.
// A preset never assigns a role or bypasses the actor's ability to grant it.
type RolePreset struct {
	Key         string
	Permissions []string
}

var presetKeys = []string{
	"cash_desk", "finance_officer", "records_officer", "people_officer",
	"payroll_officer", "approver", "self_service",
}

// RolePresets accepts contributions from multiple owners to the same preset.
// Each owner may contribute a preset once and only name its own permissions.
var RolePresets = extension.Define("access.role_presets", extension.Options[RolePreset]{
	Keys:     extension.Unkeyed,
	Validate: validatePreset,
})

func validatePreset(owner string, preset RolePreset) error {
	if !slices.Contains(presetKeys, preset.Key) || len(preset.Permissions) == 0 {
		return invalidPreset(fmt.Sprintf("invalid role preset %q from %s", preset.Key, owner))
	}
	seen := map[string]bool{}
	for _, name := range preset.Permissions {
		if !strings.HasPrefix(name, owner+".") || strings.Contains(name, "*") || seen[name] ||
			(preset.Key == "approver" && strings.HasSuffix(name, ".create")) {
			return invalidPreset(fmt.Sprintf("invalid role preset permissions for %s/%s", owner, preset.Key))
		}
		seen[name] = true
	}
	return nil
}

// Presets validates all contributing owners against the declared permission
// catalogue and returns merged suggestions in the established preset order.
// Each returned permissions slice is independent from the source and other reads.
func Presets(src extension.Source) (presets []RolePreset, err error) {
	completed := false
	defer func() {
		if !completed {
			cause, _ := recover().(error)
			presets = nil
			if cause != nil {
				err = errs.Wrap(cause, errs.Internal, "access.role_presets.unavailable")
			} else {
				err = errs.New(errs.Internal, "access.role_presets.unavailable", "")
			}
		}
	}()
	presets, err = collectPresets(src)
	completed = true
	return presets, err
}

func collectPresets(src extension.Source) ([]RolePreset, error) {
	if missingSource(src) {
		return nil, errs.New(errs.Unavailable, "access.role_presets.unavailable", "")
	}
	declared := map[string]string{}
	for _, contribution := range src.Contributions(security.Declarations.Name()) {
		if permission, ok := contribution.Item.(security.Permission); ok {
			declared[permission.Name] = contribution.Owner
		}
	}
	grouped := make(map[string]map[string]bool, len(presetKeys))
	seen := map[string]bool{}
	for _, contribution := range src.Contributions(RolePresets.Name()) {
		preset, ok := contribution.Item.(RolePreset)
		if !ok {
			return nil, invalidPreset("invalid role preset item")
		}
		if err := validatePreset(contribution.Owner, preset); err != nil {
			return nil, err
		}
		key := contribution.Owner + "/" + preset.Key
		if seen[key] {
			return nil, invalidPreset(fmt.Sprintf("role preset %s registered twice", key))
		}
		seen[key] = true
		names := map[string]bool{}
		for _, name := range preset.Permissions {
			if declared[name] != contribution.Owner {
				return nil, invalidPreset(fmt.Sprintf("role preset %s references undeclared permission %s", key, name))
			}
			names[name] = true
		}
		for name := range names {
			if strings.HasSuffix(name, ".manage") {
				view := strings.TrimSuffix(name, ".manage") + ".view"
				if declared[view] == contribution.Owner && !names[view] {
					return nil, invalidPreset(fmt.Sprintf("role preset %s must include %s with %s", key, view, name))
				}
			}
		}
		if grouped[preset.Key] == nil {
			grouped[preset.Key] = map[string]bool{}
		}
		for name := range names {
			grouped[preset.Key][name] = true
		}
	}
	result := make([]RolePreset, 0, len(grouped))
	for _, key := range presetKeys {
		names := grouped[key]
		if len(names) == 0 {
			continue
		}
		permissions := make([]string, 0, len(names))
		for name := range names {
			permissions = append(permissions, name)
		}
		sort.Strings(permissions)
		result = append(result, RolePreset{Key: key, Permissions: permissions})
	}
	return result, nil
}

func invalidPreset(detail string) *errs.Error {
	return errs.Wrap(errors.New(detail), errs.Invalid, "access.role_presets.invalid")
}

func missingSource(src extension.Source) bool {
	if src == nil {
		return true
	}
	value := reflect.ValueOf(src)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
