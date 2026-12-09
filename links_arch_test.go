package defender_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// productFiles walks Defender's non-test source files (no _testbench,
// hidden or node_modules directory, no _test.go or .test.tsx file).
func productFiles(t *testing.T, visit func(path string)) {
	t.Helper()
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, "_test.go") || strings.Contains(name, ".test.") || strings.HasSuffix(name, ".spec.ts") {
			return nil
		}
		visit(filepath.ToSlash(path))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ADR-23 R62.6: temporary passwords and forced password change are gone.
// Only the released and the dropping migrations still name the column; the
// migration list names those migrations (migrations.X, tenantmigrations.X).
func TestNoTemporaryPasswordOrForcedChangeRemains(t *testing.T) {
	forbidden := regexp.MustCompile(`TemporaryPassword|temporary_password|PasswordChangeRequired|password_change_required`)
	migrationNames := regexp.MustCompile(`\b(?:tenant)?migrations\.[A-Za-z]+`)
	productFiles(t, func(path string) {
		if strings.HasPrefix(path, "database/migrations/") {
			return
		}
		switch filepath.Ext(path) {
		case ".go", ".ts", ".tsx", ".json":
		default:
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if match := forbidden.Find(migrationNames.ReplaceAll(data, nil)); match != nil {
			t.Errorf("%s still names %s (ADR-23 R62.6)", path, match)
		}
	})
}

// sinks are the call sites a one-time link must never reach (ADR-23 R62.1,
// R62.6): loggers, the audit, error fields, old input and every flash but
// FlashSecret.
var sinks = regexp.MustCompile(`^(Log|Info|Infof|Warning|Warningf|Error|Errorf|Debug|Debugf|Printf|Println|Print|Audit|With|Field|FlashStatus|FlashNotice|FlashError|Flash|WithOld|Old)$`)

// carriesLink reports whether expr names a link's URL: a selector .URL on a
// value whose name mentions a link, or a field Old/Errors built from one.
func carriesLink(expr ast.Node) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok && selector.Sel.Name == "URL" {
			if ident, ok := selector.X.(*ast.Ident); ok && strings.Contains(strings.ToLower(ident.Name), "link") {
				found = true
			}
			if inner, ok := selector.X.(*ast.SelectorExpr); ok && strings.Contains(strings.ToLower(inner.Sel.Name), "link") {
				found = true
			}
		}
		return !found
	})
	return found
}

// ADR-23 R62.6: no non-test file passes a security.Link's URL to a logger,
// corehttp.Audit, errs.With, old input or a flash other than FlashSecret.
func TestLinksNeverReachLogsAuditErrorsOrFlashes(t *testing.T) {
	productFiles(t, func(path string) {
		if !strings.HasSuffix(path, ".go") {
			return
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			case *ast.Ident:
				name = fun.Name
			}
			if !sinks.MatchString(name) {
				return true
			}
			for _, arg := range call.Args {
				if carriesLink(arg) {
					t.Errorf("%s: a link's URL is passed to %s (ADR-23 R62.6)", path, name)
				}
			}
			return true
		})
		// Old input carries no link either.
		ast.Inspect(file, func(node ast.Node) bool {
			if kv, ok := node.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok && (key.Name == "Old" || key.Name == "Errors" || key.Name == "Metadata") && carriesLink(kv.Value) {
					t.Errorf("%s: a link's URL is put in %s (ADR-23 R62.6)", path, key.Name)
				}
			}
			return true
		})
	})
}
