package repositories

import (
	"context"
	"strings"
	"testing"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
)

// Moved with the SQL from core's authz (ADR-23 R42): a declaration is
// rejected as a whole before anything is written.
func TestCatalogueSyncRejectsInvalidDeclarationsBeforeWriting(t *testing.T) {
	valid := coresecurity.Permission{Name: "records.entries.view", Label: "View records"}
	if err := validDeclarations("records", []coresecurity.Permission{valid}); err != nil {
		t.Fatal(err)
	}
	// Exactly three segments, the first owned by the declaring module.
	for _, name := range []string{"*", "records", "records.view", "entries.view", "Records.entries.view", "records.entries.*",
		"records.entries.view.all", "records..view", "other.entries.view", "records_x.entries.view", "records.entries.", "records.entries." + strings.Repeat("a", 90)} {
		item := valid
		item.Name = name
		if _, err := (Catalogue{}).Sync(context.Background(), "records", []coresecurity.Permission{item}); errs.KindOf(err) != errs.Invalid {
			t.Errorf("accepted name %q: %v", name, err)
		}
	}
	for _, module := range []string{"", "Records", "records/view", "records-x", "other", strings.Repeat("a", 101)} {
		if _, err := (Catalogue{}).Sync(context.Background(), module, []coresecurity.Permission{valid}); errs.KindOf(err) != errs.Invalid {
			t.Errorf("accepted module %q: %v", module, err)
		}
	}
	for _, label := range []string{"", "  ", strings.Repeat("a", 256)} {
		item := valid
		item.Label = label
		if err := validDeclarations("records", []coresecurity.Permission{item}); err == nil {
			t.Error("accepted an invalid label")
		}
	}
	if err := validDeclarations("records", []coresecurity.Permission{valid, valid}); err == nil {
		t.Fatal("accepted a duplicate permission")
	}
	if _, err := (Catalogue{}).Prune(context.Background(), "Records", nil, false); errs.KindOf(err) != errs.Invalid {
		t.Fatalf("Prune accepted an invalid module: %v", err)
	}
}
