package migrations_test

import (
	"context"
	"testing"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/migrations"
	"github.com/gorazana/defender/internal/storetest"
)

// ADR-23 R64.3 §4: mailed is added to both realms' token tables. A token
// issued before v0.9.0 was issued to be mailed, so existing rows read true;
// a row written afterwards without mail reads false.
func TestTokensMailedMarksExistingRows(t *testing.T) {
	store := storetest.Open(t, nil)
	for _, table := range []string{"account_tokens", "member_account_tokens"} {
		store.Exec(t, `ALTER TABLE `+table+` DROP COLUMN mailed`)
	}
	store.Exec(t, `INSERT INTO account_tokens(id,user_id,purpose,email,token_hash,expires_at,created_at) VALUES('old',1,'invite','a@example.test','h1',9,1)`)
	store.Exec(t, `INSERT INTO member_account_tokens(tenant_id,id,user_id,purpose,email,token_hash,expires_at,created_at) VALUES(7,'old',1,'invite','a@example.test','h1',9,1),(8,'old',1,'reset','b@example.test','h2',9,1)`)
	// AddTokensMailed adds the column (as below), then marks the rows.
	for _, table := range []string{"account_tokens", "member_account_tokens"} {
		store.Exec(t, `ALTER TABLE `+table+` ADD COLUMN mailed BOOLEAN NOT NULL DEFAULT false`)
		if err := migrations.MarkTokensMailed(facades.Orm().WithContext(context.Background()).Query(), table); err != nil {
			t.Fatal(err)
		}
	}
	store.Exec(t, `INSERT INTO account_tokens(id,user_id,purpose,email,token_hash,expires_at,created_at) VALUES('new',1,'invite','a@example.test','h3',9,2)`)
	store.Exec(t, `INSERT INTO member_account_tokens(tenant_id,id,user_id,purpose,email,token_hash,expires_at,created_at) VALUES(7,'new',1,'invite','a@example.test','h3',9,2)`)
	var rows []struct {
		Realm, ID string
		Mailed    bool
	}
	if err := store.DB.Raw(`SELECT 'installation' AS realm, id, mailed FROM account_tokens UNION ALL SELECT 'tenant ' || tenant_id, id, mailed FROM member_account_tokens ORDER BY 1, 2`).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("rows = %+v", rows)
	}
	for _, row := range rows {
		if row.Mailed != (row.ID == "old") {
			t.Fatalf("%s token %s: mailed = %v; want existing rows true, new rows false", row.Realm, row.ID, row.Mailed)
		}
	}
}
