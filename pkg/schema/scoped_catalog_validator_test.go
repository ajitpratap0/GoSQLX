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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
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
		{"C1", `WITH users AS (SELECT id AS order_id FROM sales.orders) SELECT order_id FROM users`, ``},
		{"C2", `WITH users AS (SELECT id AS order_id FROM sales.orders) SELECT id FROM users`, `E column "id" does not exist in any referenced table`},
		{"C3", `WITH users AS (SELECT id AS order_id FROM sales.orders) SELECT id FROM public.users`, ``},
		{"C4", `WITH users(order_id) AS (SELECT id FROM sales.orders) SELECT u.order_id FROM users u`, ``},
		{"C5", `WITH users AS (SELECT o.missing AS id FROM sales.orders o) SELECT id FROM users`, `E column "missing" does not exist in table "sales.orders"`},
		{"C6", `WITH users AS (SELECT 1 AS x) SELECT x FROM users`, ``},
		{"C7", `WITH users AS (SELECT 1 AS x) SELECT id FROM users`, `E column "id" does not exist in any referenced table`},
		{"C8", `WITH users AS (SELECT 1 AS x) SELECT u.x FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders u WHERE u.x = 1)`, `E column "x" does not exist in table "sales.orders"`},
		{"C9", `WITH users AS (SELECT 1 AS x) SELECT u.x FROM users u WHERE EXISTS (SELECT 1 FROM sales.orders o WHERE o.id = u.x)`, ``},
		{"prior CTE", "WITH a AS (SELECT o.id FROM sales.orders o), b AS (SELECT x.id AS k FROM a x) SELECT b.k FROM b", ""},
		{"prior missing", "WITH a AS (SELECT 1 AS k), b AS (SELECT x.id FROM a x) SELECT id FROM b", `E column "id" does not exist in table "a"`},
		{"no forward reference", "WITH a AS (SELECT id FROM b), b AS (SELECT id FROM users) SELECT id FROM a", `E table "b" does not exist in schema`},
		{"no self shadow", "WITH users AS (SELECT id AS k FROM users) SELECT users.k FROM users", ""},
		{"explicit names win", "WITH c(a,b) AS (SELECT 1 AS x, 2) SELECT a, b FROM c", ""},
		{"explicit hides alias", "WITH c(a) AS (SELECT 1 AS x) SELECT c.x FROM c", `E column "x" does not exist in table "c"`},
		{"case insensitive", "WITH Totals AS (SELECT COUNT(*) AS N FROM users) SELECT t.n FROM totals t", ""},
		{"quoted dot", `WITH "a.b" AS (SELECT 1 AS "x.y") SELECT "a.b"."x.y" FROM "a.b"`, ""},
		{"alias hides CTE", "WITH c AS (SELECT 1 AS x) SELECT c.x FROM c t", `E table or alias "c" is not referenced in FROM clause`},
		{"no implicit FROM", "WITH c AS (SELECT 1 AS x) SELECT c.x FROM users", `E table or alias "c" is not referenced in FROM clause`},
		{"CTE in nested FROM", "WITH c AS (SELECT id FROM users) SELECT 1 WHERE EXISTS (SELECT c.id FROM c)", ""},
		{"inner WITH correlation", "SELECT u.id FROM users u WHERE EXISTS (WITH a AS (SELECT u.id AS k) SELECT k FROM a)", ""},
		{"inner WITH error", "SELECT u.id FROM users u WHERE EXISTS (WITH a AS (SELECT u.bad AS k) SELECT k FROM a)", `E column "bad" does not exist in table "users"`},
		{"nested shadow", "WITH c AS (SELECT 1 AS x) SELECT x FROM c WHERE EXISTS (WITH c AS (SELECT x AS y FROM c) SELECT c.y FROM c)", ""},
		{"nested shadow hides", "WITH c AS (SELECT 1 AS x) SELECT x FROM c WHERE EXISTS (WITH c AS (SELECT 1 AS y) SELECT c.x FROM c)", `E column "x" does not exist in table "c"`},
		{"join ambiguity", "WITH c AS (SELECT id FROM users) SELECT id FROM c a JOIN c b ON a.id=b.id", `W column "id" is ambiguous, exists in multiple tables: a, b`},
		{"unused body", "WITH c AS (SELECT id FROM users WHERE bad = 0) SELECT 1", `E column "bad" does not exist in any referenced table`},
		{"wrong width", "WITH c(a,b) AS (SELECT id FROM users) SELECT a FROM c", `E CTE "c" declares 2 columns but selects 1`},
		{"short list", "WITH c(a) AS (SELECT id, 1 AS b FROM users) SELECT a FROM c", "W catalog validation incomplete: partial CTE column list"},
		{"duplicate name", "WITH c AS (SELECT 1 AS x), C AS (SELECT 2 AS y) SELECT y FROM c", `E duplicate CTE name "C"`},
		{"duplicate outputs", "WITH c AS (SELECT id, id FROM users) SELECT id FROM c", "W catalog validation incomplete: duplicate CTE output"},
		{"duplicate list", "WITH c(x,X) AS (SELECT 1, 2) SELECT x FROM c", "W catalog validation incomplete: duplicate CTE output"},
		{"bare date has no portable name", "WITH c AS (SELECT CURRENT_DATE) SELECT x FROM c", "W catalog validation incomplete: unnamed CTE output"},
		{"named date", "WITH c(x) AS (SELECT CURRENT_DATE) SELECT x FROM c", ""},
		{"CTE body cannot see later alias", "WITH c AS (SELECT u.id) SELECT c.id FROM c JOIN users u ON u.id=c.id", `E table or alias "u" is not referenced in FROM clause`},
		{"independent reference", "WITH c AS (SELECT 1 AS x) SELECT u.bad FROM c JOIN users u ON c.x=u.id", `E column "bad" does not exist in table "users"`},
		{"unnamed", "WITH users AS (SELECT 1+1) SELECT users.x FROM users", "W catalog validation incomplete: unnamed CTE output"},
		{"composite wildcard width", "WITH c(a,b) AS (SELECT (f(id)).* FROM users) SELECT c.a FROM c", "W catalog validation incomplete: CTE wildcard"},
		{"composite wildcard single", "WITH c(a) AS (SELECT (f(id)).* FROM users) SELECT c.a FROM c", "W catalog validation incomplete: CTE wildcard"},
		{"composite quoted star", `WITH c(a) AS (SELECT (f(id))."*" FROM users) SELECT c.a FROM c`, ""},
		{"unknown width", "WITH users(x) AS (SELECT o.* FROM sales.orders o) SELECT users.x FROM users", "W catalog validation incomplete: CTE wildcard"},
		{"unknown shadows physical", "WITH users AS (SELECT * FROM sales.orders) SELECT users.x FROM users", "W catalog validation incomplete: CTE wildcard"},
		{"unknown prior", "WITH users AS (SELECT 1), b AS (SELECT x FROM users) SELECT x FROM b", "W catalog validation incomplete: unnamed CTE output"},
		{"derived source", "WITH c AS (SELECT d.x FROM (SELECT 1 AS x) d) SELECT x FROM c", "W catalog validation incomplete: derived table columns"},
		{"derived sees CTE", "WITH c AS (SELECT 1 AS x) SELECT d.x FROM (SELECT x FROM c) d", "W catalog validation incomplete: derived table columns"},
		{"set body", "WITH users AS (SELECT 1 UNION SELECT 2) SELECT users.x FROM users", "W catalog validation incomplete: CTE body"},
		{"recursive", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT x FROM c", "W catalog validation incomplete: recursive WITH"},
		{"relation column list", "WITH c AS (SELECT 1 AS x) SELECT t.y FROM c t(y)", "W catalog validation incomplete: column alias list"},
		{"no CTE statement leak", "WITH users AS (SELECT 1 AS x) SELECT x FROM users; SELECT id FROM users", ""},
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
		{"incomplete alias last", "SELECT x.uid FROM orders x JOIN users AS x(uid) ON 1 = 1", "W catalog validation incomplete: column alias list"},
		{"incomplete alias first", "SELECT x.uid FROM users AS x(uid) JOIN orders x ON 1 = 1", "W catalog validation incomplete: column alias list"},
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
		{"distinct dotted I", `SELECT "İ".id, i.id FROM users "İ", orders i`, ""},
		{"alias shadowing", "SELECT x.id FROM users x WHERE EXISTS (SELECT x.id FROM orders x)", ""},
		{"self join aliases", "SELECT a.id FROM users a JOIN users b ON a.id = b.id", ""},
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

func TestScopedCatalogDuplicateAliases(t *testing.T) {
	cat := scopeCatalog()
	public, _ := cat.GetSchema("public")
	users, _ := public.GetTable("users")
	users.AddColumn(&schema.Column{Name: "email"})
	v := schema.NewScopedCatalogValidator(cat)
	for _, tc := range []struct{ sql, alias string }{
		{"SELECT x.email FROM users x JOIN orders x ON x.id = 1", "x"},
		{"SELECT x.email FROM orders x JOIN users x ON x.id = 1", "x"},
		{"SELECT x.* FROM users AS x JOIN orders AS x ON 1 = 1", "x"},
		{"SELECT x.id FROM users x JOIN users x ON 1 = 1", "x"},
		{"SELECT x.id FROM users X, orders x", "x"},
		{"SELECT 1 FROM orders x JOIN users x ON 1 = 1 WHERE EXISTS (SELECT x.email)", "x"},
		{"SELECT 1 FROM users x WHERE EXISTS (SELECT x.bad FROM orders x JOIN users x ON 1 = 1)", "x"},
		{"SELECT x.id, COUNT(*) FROM users x JOIN orders x ON x.bad = 1", "x"},
		{"SELECT 1 FROM users x JOIN orders x USING (id)", "x"},
		{"SELECT users.email FROM users JOIN orders AS users ON 1 = 1", "users"},
		{"SELECT users.email FROM orders AS users JOIN users ON 1 = 1", "users"},
		{`SELECT "Σ".email FROM orders "σ", users "ς"`, "ς"},
		{"SELECT id FROM users x, orders x", "x"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			got, err := v.Validate(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			want := `duplicate table alias "` + tc.alias + `"`
			if len(got) != 1 || got[0].Severity != "error" || got[0].Message != want ||
				got[0].Suggestion == "" || strings.Contains(got[0].Suggestion, "x.id") {
				t.Fatalf("want only %s with a suggestion, got %+v", want, got)
			}
		})
	}
	for _, from := range []string{
		"users x, orders x, users AS x(uid)",
		"users AS x(uid), users x, orders x",
		"orders x, users AS x(uid), users x",
	} {
		got, err := v.Validate("SELECT x.bad FROM " + from)
		if err != nil || len(got) != 2 ||
			!slices.ContainsFunc(got, func(d schema.ValidationError) bool {
				return d.Severity == "error" && d.Message == `duplicate table alias "x"`
			}) ||
			!slices.ContainsFunc(got, func(d schema.ValidationError) bool {
				return d.Severity == "warning" && strings.Contains(d.Message, "incomplete")
			}) {
			t.Errorf("%s: want a duplicate error and an incomplete warning, got %+v, %v", from, got, err)
		}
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
		"SELECT public.users.id, sales.users.sales_only FROM public.users JOIN sales.users ON public.users.id = sales.users.sales_only",
		`SELECT sales."order.items"."item.id" FROM sales."order.items"`,
		"SELECT u.sales_only FROM sales.users u WHERE EXISTS (SELECT 1 FROM orders o WHERE sales_only = o.id)",
	} {
		if ds, err := v.Validate(q); err != nil || len(ds) != 0 {
			t.Errorf("%s: %v %v", q, ds, err)
		}
	}
	for _, q := range []string{
		"SELECT users.id FROM public.users, sales.users",
		"SELECT users.id FROM sales.users, public.users",
		"SELECT 1 FROM sales.users, public.users WHERE EXISTS (SELECT users.id)",
	} {
		ds, err := v.Validate(q)
		if err != nil || len(ds) != 1 || ds[0].Severity != "error" || !strings.Contains(ds[0].Message, "ambiguous") || ds[0].Suggestion == "" {
			t.Errorf("%s: want an ambiguous qualifier error with a suggestion, got %+v, %v", q, ds, err)
		}
	}
	// When both inputs supply id, suggesting users.id would still be ambiguous.
	users.AddColumn(&schema.Column{Name: "id"})
	ds, err := v.Validate("SELECT id FROM public.users, sales.users")
	if err != nil || len(ds) != 1 || ds[0].Severity != "warning" || !strings.Contains(ds[0].Suggestion, "schema-qualified") {
		t.Fatalf("want an unambiguous qualification suggestion, got %+v, %v", ds, err)
	}
	ds, err = v.Validate("SELECT u.sales_only FROM sales.users u WHERE EXISTS (SELECT 1 FROM orders u WHERE u.sales_only = 1)")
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

func TestScopedCatalogScalarWith(t *testing.T) {
	tree, err := gosqlx.ParseWithDialect("WITH 5 AS five SELECT five + 1", keywords.DialectClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	cat := scopeCatalog()
	got := schema.NewScopedCatalogValidator(cat).ValidateAST(tree)
	if !slices.Equal(got, schema.ValidateQueryScoped(tree, cat)) {
		t.Fatal("scoped AST diagnostics differ")
	}
	if len(got) != 1 || got[0].Severity != "warning" || got[0].Message != "catalog validation incomplete: scalar WITH" {
		t.Fatalf("expected only an incomplete scalar WITH warning, got %v", got)
	}
}

func TestScopedCatalogCTEOwnership(t *testing.T) {
	const sql = "WITH users AS (SELECT id AS x FROM public.users) SELECT x FROM users"
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	before := tree.SQL()
	cat := scopeCatalog()
	v := schema.NewScopedCatalogValidator(cat)
	for range 4 {
		t.Run("shared CTE", func(t *testing.T) {
			t.Parallel()
			if ds := v.ValidateAST(tree); len(ds) != 0 {
				t.Fatal(ds)
			}
			if tree.SQL() != before {
				t.Error("caller AST changed")
			}
			// Legacy callers should still see only the physical users(id).
			ds := schema.ValidateQuery(tree, cat)
			if len(ds) != 1 || ds[0].Message != `column "x" does not exist in any referenced table` {
				t.Errorf("legacy behavior changed: %v", ds)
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
		"WITH RECURSIVE c AS (SELECT 1 AS x) SELECT x FROM c",
		"SELECT d.x FROM (SELECT 1 AS x) d",
		"SELECT 1 UNION SELECT 2",
		"SELECT id FROM users NATURAL JOIN orders",
		"CREATE TABLE foo (id INT)",
	} {
		if ds, err := v.Validate(sql); err != nil || len(ds) != 1 || ds[0].Severity != "warning" || !strings.Contains(ds[0].Message, "incomplete") {
			t.Errorf("%s: %v %v", sql, ds, err)
		}
	}
}
