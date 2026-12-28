// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package metric

import (
	"database/sql"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	_ "modernc.org/sqlite"
)

func TestIllustrationMatchesSQLite(t *testing.T) {
	const ddl = "CREATE TABLE orders(id INT PRIMARY KEY,total INT);CREATE TABLE items(id INT PRIMARY KEY,order_id INT);"
	const query = "SELECT SUM(o.total) FROM orders o JOIN items i ON o.id=i.order_id"
	cat, err := schema.LoadCatalogFromDDL(ddl)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(query, "o.id", cat)
	if err != nil || result.Example == nil {
		t.Fatalf("illustration: %+v %v", result, err)
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(t.Context(), ddl+"INSERT INTO orders VALUES(1,100),(2,100); INSERT INTO items VALUES(1,1),(2,1),(3,2)"); err != nil {
		t.Fatal(err)
	}
	for statement, want := range map[string]int{
		query: result.Example.Joined,
		"SELECT SUM(DISTINCT o.total) FROM orders o JOIN items i ON o.id=i.order_id":                   result.Example.Distinct,
		"SELECT SUM(o.total) FROM orders o WHERE EXISTS (SELECT 1 FROM items i WHERE i.order_id=o.id)": result.Example.Once,
	} {
		var total int
		if err := db.QueryRowContext(t.Context(), statement).Scan(&total); err != nil || total != want {
			t.Fatalf("%s: got %d, want %d (%v)", statement, total, want, err)
		}
	}
}
