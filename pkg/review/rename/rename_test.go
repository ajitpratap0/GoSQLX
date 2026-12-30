// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rename_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/review/rename"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func catalog() *schema.Catalog {
	c := schema.NewCatalog()
	c.DefaultSchema = "app"
	for _, name := range []string{"app", "audit"} {
		s := schema.NewSchema(name)
		orders := schema.NewTable("orders")
		for _, column := range []string{"id", "price", "note"} {
			orders.AddColumn(&schema.Column{Name: column})
		}
		s.AddTable(orders)
		c.AddSchema(s)
	}
	items := schema.NewTable("items")
	items.AddColumn(&schema.Column{Name: "id"})
	items.AddColumn(&schema.Column{Name: "cost"})
	c.Schemas["app"].AddTable(items)
	return c
}

func TestPreview(t *testing.T) {
	c := catalog()
	for _, tc := range []struct{ table, query, want string }{
		{"orders", "select price, id from orders where price>0;",
			"select cost AS price, id from orders where cost>0;"},
		{"app.orders", "SELECT o.Price AS total, o.price p FROM orders AS o WHERE o.price IS NOT NULL",
			"SELECT o.cost AS total, o.cost p FROM orders AS o WHERE o.cost IS NOT NULL"},
		{"APP.orders", "SELECT 'π price', /* price */ o . Price -- price\r\nFROM app.orders o WHERE note='price' AND o.price=2",
			"SELECT 'π price', /* price */ o . cost AS Price -- price\r\nFROM app.orders o WHERE note='price' AND o.cost=2"},
		{"orders", "SELECT price.price FROM orders price WHERE price.price=price.price",
			"SELECT price.cost AS price FROM orders price WHERE price.cost=price.cost"},
		{"app.orders", "SELECT a.price, o.price + a.price AS diff FROM orders o LEFT JOIN audit.orders a ON o.price=a.price WHERE a.price>o.price",
			"SELECT a.price, o.cost + a.price AS diff FROM orders o LEFT JOIN audit.orders a ON o.cost=a.price WHERE a.price>o.cost"},
		{"orders", "SELECT o.id FROM orders o JOIN items i ON o.price=i.cost WHERE i.cost>0",
			"SELECT o.id FROM orders o JOIN items i ON o.cost=i.cost WHERE i.cost>0"},
		{"orders", "SELECT app.orders.price FROM app.orders",
			"SELECT app.orders.cost AS price FROM app.orders"},
		{"orders", "SELECT o./*price*/price, o.price AS price FROM orders o WHERE o.price=1 OR o.price=2",
			"SELECT o./*price*/cost AS price, o.cost AS price FROM orders o WHERE o.cost=1 OR o.cost=2"},
		{"orders", "SELECT a.price, b.price FROM orders a JOIN orders b ON a.price=b.price",
			"SELECT a.cost AS price, b.cost AS price FROM orders a JOIN orders b ON a.cost=b.cost"},
		{"orders", "SELECT 1 FROM orders WHERE price > 0", "SELECT 1 FROM orders WHERE cost > 0"},
		{"orders", "SELECT price + 1 AS gross, id + 1 FROM orders",
			"SELECT cost + 1 AS gross, id + 1 FROM orders"},
		{"orders", "SELECT 'price' AS price", "SELECT 'price' AS price"},
		{"orders", "SELECT price FROM audit.orders", "SELECT price FROM audit.orders"},
		{"orders", "SELECT id AS price FROM orders", "SELECT id AS price FROM orders"},
	} {
		t.Run(tc.query, func(t *testing.T) {
			t.Parallel()
			for range 3 {
				got, err := rename.Preview(tc.query, c, tc.table, "price", "cost")
				if err != nil || got != tc.want {
					t.Fatalf("got %q, %v, want %q", got, err, tc.want)
				}
			}
		})
	}
	t.Cleanup(func() {
		if !reflect.DeepEqual(c, catalog()) {
			t.Error("caller catalog changed")
		}
	})
}

func TestRefuse(t *testing.T) {
	c := catalog()
	check := func(q string, cat *schema.Catalog, table, old, next string) {
		t.Helper()
		if got, err := rename.Preview(q, cat, table, old, next); err == nil || got != q {
			t.Errorf("Preview(%q, %q, %q, %q) = %q, %v", q, table, old, next, got, err)
		}
	}
	for _, q := range []string{
		"SELECT price FROM orders /*! WHERE price=1 */",
		"SELECT price FROM orders JOIN items USING (id)",
		"SELECT * FROM orders", "SELECT price FROM orders ORDER BY price",
		"SELECT price FROM orders; SELECT 1", "UPDATE orders SET price=2",
		"SELECT price + 1 FROM orders",
		"SELECT id, -o.price FROM orders o",
		"SELECT o.price, o.price + 1 FROM orders o",
		`SELECT price FROM "Orders"`,
		`SELECT price FROM "orders"`,
		"SELECT price FROM `orders`",
		`SELECT price FROM "App".orders`,
		`SELECT o.price FROM orders "O"`,
		`SELECT "O".price FROM orders o`,
		`SELECT o.price FROM orders o JOIN "Items" i ON o.id=i.id`,
		`SELECT price FROM orders WHERE "Id" > 0`,
		"SELECT o.price FROM orders o WHERE EXISTS (SELECT 1 FROM audit.orders o WHERE o.price=2)",
		"SELECT price FROM orders o JOIN audit.orders a ON o.id=a.id",
		"SELECT price FROM orders o JOIN items i ON o.id=i.id",
		"SELECT cost FROM orders o JOIN items i ON o.id=i.id",
		"SELECT id AS cost FROM orders WHERE price>0",
		"SELECT price FROM orders WHERE missing=1", "SELECT price FROM",
		`SELECT "price" FROM orders`,
	} {
		check(q, c, "app.orders", "price", "cost")
	}
	const q = "SELECT price FROM orders"
	for _, next := range []string{"ID", "Price", "", "a.b", "1name", "x; DROP TABLE orders", "select", "current_date", "current_user"} {
		check(q, c, "orders", "price", next)
	}
	check(q, nil, "orders", "price", "cost")
	check(q, c, "app.orders", "absent", "cost")
	check(q, c, "a.b.orders", "price", "cost")
	c.DefaultSchema = ""
	check("SELECT price FROM app.orders", c, "orders", "price", "cost")
}

func TestDefaultSchemaMiss(t *testing.T) {
	c := catalog()
	delete(c.Schemas["app"].Tables, "orders")
	for _, tc := range []struct{ name, table, query string }{
		{"target", "orders", "SELECT price FROM audit.orders"},
		{"from", "audit.orders", "SELECT price FROM orders"},
		{"join", "audit.orders", "SELECT o.price FROM items i JOIN orders o ON i.id=o.id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := rename.Preview(tc.query, c, tc.table, "price", "cost"); err == nil || got != tc.query {
				t.Fatalf("unexpected fallback to audit.orders: %q, %v", got, err)
			}
		})
	}
	const qualified = "SELECT price FROM audit.orders"
	if got, err := rename.Preview(qualified, c, "audit.orders", "price", "cost"); err != nil || got != "SELECT cost AS price FROM audit.orders" {
		t.Fatalf("explicit schema: %q, %v", got, err)
	}
}

func TestAppliedRenameIsStable(t *testing.T) {
	q, err := rename.Preview("SELECT price FROM orders WHERE price > 0", catalog(), "orders", "price", "cost")
	if err != nil {
		t.Fatal(err)
	}
	after, err := schema.LoadCatalogFromDDL("CREATE TABLE orders(id INT, cost INT)")
	if err != nil {
		t.Fatal(err)
	}
	again, err := rename.Preview(q, after, "orders", "price", "cost")
	if err != nil || again != q {
		t.Fatalf("second preview %q, %v", again, err)
	}
	if _, err := rename.Preview("SELECT price FROM orders", after, "orders", "price", "cost"); err == nil {
		t.Fatal("stale query accepted")
	}
}

func TestReservedRename(t *testing.T) {
	const query = "SELECT price FROM orders"
	for _, name := range []string{"window", "WinDow", "returning"} {
		if got, err := rename.Preview(query, catalog(), "orders", "price", name); err == nil || got != query {
			t.Errorf("unsafe preview %q, %v", got, err)
		}
	}
}
