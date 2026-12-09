package defender_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Test support stays out of the product (ADR-23 R59.4, R59.6; as core's
// A-7): no non-test file outside those packages imports testing/accounttest,
// testing/browsertest or internal/storetest, so they register no route,
// binding or setting and Defender's route list is the same with or without
// them imported.
func TestNonTestCodeNeverImportsTestSupport(t *testing.T) {
	support := []string{"testing/accounttest", "testing/browsertest", "internal/storetest"}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "node_modules") {
				return filepath.SkipDir
			}
			for _, dir := range support {
				if filepath.ToSlash(path) == dir {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imported, _ := strconv.Unquote(spec.Path.Value)
			for _, dir := range support {
				if imported == "github.com/gorazana/defender/"+dir {
					t.Errorf("%s imports test support %s", path, imported)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
