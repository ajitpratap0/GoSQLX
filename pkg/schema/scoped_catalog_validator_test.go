// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func scopeCatalog() *schema.Catalog {
	c := schema.NewCatalog()
	c.DefaultSchema = "public"
	for _, p := range [][2]string{{"public", "users"}, {"sales", "orders"}} {
		s := schema.NewSchema(p[0])
		tab := schema.NewTable(p[1])
		tab.AddColumn(&schema.Column{Name: "id", DataType: "INT"})
		s.AddTable(tab)
		c.AddSchema(s)
	}
	return c
}

func TestScopedCatalog(t *testing.T) {
	cat := scopeCatalog()
	v := schema.NewScopedCatalogValidator(cat)
	// Every failing query should identify just the offending reference.
	for _, tc := range []struct{ name, sql, want string }{
		{"P1", `SELECT u.id FROM users u`, ``},
		{"P2", `SELECT u.missing FROM users u`, `E column "missing" does not exist in table "users"`},
		{"Q1", `SELECT id FROM public.users`, ``},
		{"Q2", `SELECT o.id FROM sales.orders o`, ``},
		{"Q3", `SELECT sales.orders.id FROM sales.orders`, ``},
		{"Q4", `SELECT orders.id FROM sales.orders`, ``},
		{"Q5", `SELECT o.id FROM orders o`, ``},
		{"Q6", `SELECT o.missing FROM sales.orders o`, `E column "missing" does not exist in table "sales.orders"`},
		{"Q7", `SELECT o.id FROM public.orders o`, `E table "public.orders" does not exist in schema`},
		{"Q8", `SELECT x.id FROM users u`, `E table or alias "x" is not referenced in FROM clause`},
		{"E1", `SELECT u.id FROM users u WHERE EXISTS (SELECT o.missing FROM sales.orders o)`, `E column "missing" does not exist in table "sales.orders"`},
		{"E2", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.missing = 1)`, `E column "missing" does not exist in table "sales.orders"`},
		{"E3", `SELECT id FROM users WHERE EXISTS (SELECT missing FROM users)`, `E column "missing" does not exist in any referenced table`},
		{"R1", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.id = u.id)`, ``},
		{"R2", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.id = u.missing)`, `E column "missing" does not exist in table "users"`},
		{"R3", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.missing = u.id)`, `E column "missing" does not exist in table "sales.orders"`},
		{"R4", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.id = x.id)`, `E table or alias "x" is not referenced in FROM clause`},
		{"R5", `SELECT u.id FROM users u WHERE EXISTS (SELECT id FROM sales.orders o WHERE id = u.id)`, ``},
		{"J1", `SELECT id FROM public.users u JOIN sales.orders o ON u.id = o.id`, `W column "id" is ambiguous, exists in multiple tables: u, o`},
		{"J2", `SELECT u.id, o.id FROM public.users u JOIN sales.orders o ON u.id = o.id`, ``},
		{"J6", `SELECT u.id FROM users u JOIN sales.orders o ON u.id = o.missing`, `E column "missing" does not exist in table "sales.orders"`},
		{"O1", `SELECT o.id AS k FROM sales.orders o ORDER BY k`, ``},
		{"O2", `SELECT o.id FROM sales.orders o ORDER BY o.missing`, `E column "missing" does not exist in table "sales.orders"`},
		{"G1", `SELECT id, COUNT(*) FROM users`, `E non-aggregated column(s) (id) mixed with aggregate functions in SELECT without GROUP BY`},
		{"G2", `SELECT o.id, COUNT(*) FROM sales.orders o GROUP BY o.id`, ``},
		{"group by alias", "SELECT id, COUNT(*) FROM public.users u GROUP BY u.id", ""},
		{"group by bare", "SELECT public.users.id, COUNT(*) FROM public.users GROUP BY id", ""},
		{"outer constant", "SELECT u.id FROM users u WHERE EXISTS (SELECT u.id, COUNT(*) FROM orders o)", ""},
		{"inner ungrouped", "SELECT u.id FROM users u WHERE EXISTS (SELECT o.id, COUNT(*) FROM orders o)", "E non-aggregated column(s) (o.id) mixed with aggregate functions in SELECT without GROUP BY"},
		{"group by short", "SELECT users.id, COUNT(*) FROM public.users GROUP BY public.users.id", ""},
		{"different bindings", "SELECT a.id, COUNT(*) FROM users a JOIN users b ON a.id=b.id GROUP BY b.id", `E column "a.id" must appear in GROUP BY or be used in an aggregate function`},
		{"window count", "SELECT id, COUNT(*) OVER () FROM public.users", ""},
		{"window expression", "SELECT id, 1 + SUM(id) OVER (PARTITION BY id ORDER BY id) FROM users", ""},
		{"window argument", "SELECT id, SUM(bad) OVER () FROM users", `E column "bad" does not exist in any referenced table`},
		{"window partition", "SELECT id, COUNT(*) OVER (PARTITION BY bad) FROM users", `E column "bad" does not exist in any referenced table`},
		{"window order", "SELECT id, COUNT(*) OVER (ORDER BY bad) FROM users", `E column "bad" does not exist in any referenced table`},
		{"named window", "SELECT COUNT(*) OVER w FROM users WINDOW w AS (ORDER BY bad)", `E column "bad" does not exist in any referenced table`},
		{"bare date and time", "SELECT CURRENT_DATE, current_timestamp, COUNT(*) FROM users", ""},
		{"quoted date", `SELECT "CURRENT_DATE" FROM users`, `E column "CURRENT_DATE" does not exist in any referenced table`},
		{"qualified timestamp", "SELECT u.CURRENT_TIMESTAMP FROM users u", `E column "CURRENT_TIMESTAMP" does not exist in table "users"`},
		{"renamed column", "SELECT u.uid FROM public.users AS u(uid)", "W catalog validation incomplete: column alias list"},
		{"hidden column", "SELECT u.id FROM public.users AS u(uid)", "W catalog validation incomplete: column alias list"},
		{"shadowed source", "SELECT u.id FROM users u WHERE EXISTS (SELECT u.uid FROM users AS u(uid))", "W catalog validation incomplete: column alias list"},
		{"unsupported short", "SELECT orders.id FROM db.sales.orders", "W catalog validation incomplete: unsupported FROM source"},
		{"unsupported full", "SELECT db.sales.orders.id FROM db.sales.orders", "W catalog validation incomplete: unsupported FROM source"},
		{"unsupported aliased", "SELECT o.id FROM db.sales.orders o", "W catalog validation incomplete: unsupported FROM source"},
		{"unsupported dotted", `SELECT "my.orders".id FROM db.sales."my.orders"`, "W catalog validation incomplete: unsupported FROM source"},
		{"Q9", `SELECT id FROM sales.orders`, ``},
		{"Q10", `SELECT u.id FROM public.users u`, ``},
		{"E4", `SELECT u.id FROM public.users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.missing = u.id)`, `E column "missing" does not exist in table "sales.orders"`},
		{"R6", `SELECT u.id FROM public.users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.id = u.id)`, ``},
		{"R7", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE EXISTS (SELECT 1 WHERE o.id = u.missing))`, `E column "missing" does not exist in table "users"`},
		{"R8", `SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders u WHERE u.missing = 1)`, `E column "missing" does not exist in table "sales.orders"`},
		{"IN", "SELECT id FROM users WHERE id IN (SELECT o.missing FROM sales.orders o)", `E column "missing" does not exist in table "sales.orders"`},
		{"scalar", "SELECT (SELECT MAX(o.id) FROM orders o WHERE o.id = u.id) FROM users u", ""},
		{"scalar error", "SELECT (SELECT MAX(o.bad) FROM orders o) FROM users u", `E column "bad" does not exist in table "orders"`},
		{"alias hides base", "SELECT users.id FROM public.users u", `E table or alias "users" is not referenced in FROM clause`},
		{"no inner leak", "SELECT o.id FROM users u WHERE EXISTS (SELECT 1 FROM orders o)", `E table or alias "o" is not referenced in FROM clause`},
		{"no statement leak", "SELECT u.id FROM users u; SELECT u.id FROM orders o", `E table or alias "u" is not referenced in FROM clause`},
		{"unknown schema", "SELECT id FROM absent.users", `E table "absent.users" does not exist in schema`},
		{"missing nested table", "SELECT 1 WHERE EXISTS (SELECT x.id FROM sales.unknown_table x)", `E table "sales.unknown_table" does not exist in schema`},
		{"case", "SELECT u.id FROM PUBLIC.USERS U", ""},
		{"count star", "SELECT COUNT(*) FROM public.users", ""},
		{"cast", "SELECT CAST(u.id AS BIGINT) FROM public.users u", ""},
		{"case expression", "SELECT CASE WHEN u.id = 1 THEN u.id ELSE 0 END FROM public.users u", ""},
		{"join", "SELECT u.id FROM public.users u JOIN sales.orders o ON o.id = u.id", ""},
		{"quoted column", `SELECT u."id" FROM public.users u`, ""},
		{"quoted missing column", `SELECT u."missing" FROM public.users u`, `E column "missing" does not exist in table "public.users"`},
		{"order position", "SELECT u.id FROM public.users u ORDER BY 1", ""},
		{"nested having", "SELECT id FROM users WHERE EXISTS (SELECT o.id FROM orders o GROUP BY o.id HAVING MAX(o.bad) > 1)", `E column "bad" does not exist in table "orders"`},
		{"later join alias", "SELECT u.id FROM users u JOIN orders o ON u.id = x.id JOIN users x ON x.id = o.id", `E table or alias "x" is not referenced in FROM clause`},
		{"qualified star", "SELECT z.* FROM users u", `E table or alias "z" is not referenced in FROM clause`},
		{"quoted alias", `SELECT "o.x".id FROM sales.orders AS "o.x"`, ""},
		{"quoted qualifier is one part", `SELECT "sales.orders".id FROM sales.orders`, `E table or alias "sales.orders" is not referenced in FROM clause`},
		{"quoted table is one part", `SELECT id FROM "sales.orders"`, `E table "sales.orders" does not exist in schema`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.Validate(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := gosqlx.Parse(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if !slices.Equal(got, v.ValidateAST(tree)) || !slices.Equal(got, schema.ValidateQueryScoped(tree, cat)) {
				t.Fatal("SQL and AST diagnostics differ")
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected diagnostics: %v", got)
				}
				return
			}
			sev := "error"
			if strings.HasPrefix(tc.want, "W ") {
				sev = "warning"
			}
			if len(got) != 1 || got[0].Severity != sev || got[0].Message != tc.want[2:] {
				t.Fatalf("want %s, got %v", tc.want, got)
			}
		})
	}
}

func TestScopedCatalogIncompleteSourceIsolation(t *testing.T) {
	v := schema.NewScopedCatalogValidator(scopeCatalog())
	for _, sql := range []string{
		"SELECT x.id FROM public.users AS u(uid)",
		"SELECT x.id FROM db.sales.orders",
		"SELECT x.id FROM db.sales.x AS o",
	} {
		ds, err := v.Validate(sql)
		if err != nil || len(ds) != 2 || ds[0].Severity != "warning" || ds[1].Severity != "error" ||
			ds[1].Message != `table or alias "x" is not referenced in FROM clause` {
			t.Errorf("%s: %v %v", sql, ds, err)
		}
	}
}

func TestScopedCatalogNilInputs(t *testing.T) {
	const sql = "SELECT id FROM users"
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	check := func(ds []schema.ValidationError, want string) {
		t.Helper()
		if len(ds) != 1 || ds[0].Severity != "error" || ds[0].Message != want {
			t.Errorf("want one error %q, got %v", want, ds)
		}
	}
	var zero schema.ScopedCatalogValidator
	for _, v := range []*schema.ScopedCatalogValidator{schema.NewScopedCatalogValidator(nil), &zero, nil} {
		ds, err := v.Validate(sql)
		if err != nil {
			t.Fatal(err)
		}
		check(ds, "catalog is nil")
		check(v.ValidateAST(tree), "catalog is nil")
	}
	cat := scopeCatalog()
	check(schema.ValidateQueryScoped(tree, nil), "catalog is nil")
	check(schema.NewScopedCatalogValidator(cat).ValidateAST(nil), "AST is nil")
	check(schema.ValidateQueryScoped(nil, cat), "AST is nil")
}

func TestScopedCatalogLookup(t *testing.T) {
	c := scopeCatalog()
	v := schema.NewScopedCatalogValidator(c)
	sales, _ := c.GetSchema("sales")
	users := schema.NewTable("users")
	users.AddColumn(&schema.Column{Name: "sales_only"})
	sales.AddTable(users)
	dotted := schema.NewTable("order.items")
	dotted.AddColumn(&schema.Column{Name: "item.id"})
	sales.AddTable(dotted)
	for _, q := range []string{
		"SELECT id FROM users",
		"SELECT sales_only FROM sales.users",
		`SELECT sales."order.items"."item.id" FROM sales."order.items"`,
		"SELECT u.sales_only FROM sales.users u WHERE EXISTS (SELECT 1 FROM orders o WHERE sales_only = o.id)",
	} {
		if ds, err := v.Validate(q); err != nil || len(ds) != 0 {
			t.Errorf("%s: %v %v", q, ds, err)
		}
	}
	ds, err := v.Validate("SELECT u.sales_only FROM sales.users u WHERE EXISTS (SELECT 1 FROM orders u WHERE u.sales_only = 1)")
	if err != nil || len(ds) != 1 || ds[0].Message != `column "sales_only" does not exist in table "orders"` {
		t.Fatalf("inner alias must hide outer: %v %v", ds, err)
	}
	c.DefaultSchema = ""
	ds, err = v.Validate("SELECT id FROM users")
	if err != nil || len(ds) != 1 || ds[0].Severity != "error" || !strings.Contains(ds[0].Message, "ambiguous table reference") {
		t.Fatalf("ambiguous table: %v %v", ds, err)
	}
}

func TestScopedCatalogOwnership(t *testing.T) {
	const sql = "SELECT u.id FROM users u WHERE EXISTS (\nSELECT o.missing FROM sales.orders o WHERE o.id=u.id)"
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	before := tree.SQL()
	v := schema.NewScopedCatalogValidator(scopeCatalog())
	for range 4 {
		t.Run("shared AST", func(t *testing.T) {
			t.Parallel()
			ds := v.ValidateAST(tree)
			if len(ds) != 1 || ds[0].Line != 2 || ds[0].Column != 8 || ds[0].Suggestion == "" {
				t.Fatalf("missing position or suggestion: %+v", ds)
			}
			if tree.SQL() != before {
				t.Error("caller AST changed")
			}
		})
	}
}

func TestScopedCatalogCompatibility(t *testing.T) {
	cat := scopeCatalog()
	v := schema.NewScopedCatalogValidator(cat)
	old := schema.NewCatalogValidator(cat)
	for _, sql := range []string{"UPDATE users SET bad = 1", "INSERT INTO users (id) VALUES (1,2)", "DELETE FROM users WHERE missing = 1"} {
		got, err := v.Validate(sql)
		want, oldErr := old.Validate(sql)
		if err != nil || oldErr != nil || len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v vs %v %v", sql, got, err, want, oldErr)
		}
	}
	if ds, err := v.Validate("SELECT * FROM"); ds != nil || !errors.Is(err, gosqlx.ErrSyntax) {
		t.Errorf("parse error: %v %v", ds, err)
	}
	for _, sql := range []string{
		"WITH users AS (SELECT 1 AS x) SELECT x FROM users",
		"SELECT d.x FROM (SELECT 1 AS x) d",
		"SELECT 1 UNION SELECT 2",
		"SELECT id FROM users JOIN orders USING (id)",
		"CREATE TABLE foo (id INT)",
	} {
		if ds, err := v.Validate(sql); err != nil || len(ds) != 1 || ds[0].Severity != "warning" || !strings.Contains(ds[0].Message, "incomplete") {
			t.Errorf("%s: %v %v", sql, ds, err)
		}
	}
}
