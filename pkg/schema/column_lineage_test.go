// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func columnLineageCatalog(t testing.TB) *schema.Catalog {
	t.Helper()
	s, err := schema.LoadFromDDL(`
		CREATE TABLE users (id INT, name TEXT, email TEXT, org_id INT, tags TEXT);
		CREATE TABLE orders (id INT, user_id INT, total INT, status TEXT, day INT);
		CREATE TABLE orgs (org_id INT, name TEXT, parent INT);
		CREATE TABLE archived (id INT, name TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	s.Name = "app"
	other := schema.NewSchema("other")
	table := schema.NewTable("users")
	table.AddColumn(&schema.Column{Name: "id"})
	other.AddTable(table)
	// Written to the map directly, so the order of its columns is unknown.
	loose := schema.NewTable("loose")
	loose.Columns["a"], loose.Columns["b"] = &schema.Column{Name: "a"}, &schema.Column{Name: "b"}
	other.AddTable(loose)
	cat := schema.NewCatalog()
	cat.AddSchema(s)
	cat.AddSchema(other)
	cat.DefaultSchema = "app"
	return cat
}

// describe writes a report as "name=table.column+table.column, name=?". The
// default schema is left out.
func describe(r schema.LineageReport) string {
	var outs []string
	for _, o := range r.Outputs {
		var in []string
		for _, c := range o.Inputs {
			in = append(in, strings.TrimPrefix(c.Schema+"."+c.Table+"."+c.Name, "app."))
		}
		text := o.Name + "=" + strings.Join(in, "+")
		if !o.Resolved {
			text = o.Name + "=?"
		}
		outs = append(outs, text)
	}
	return strings.Join(outs, ", ")
}

func traceColumns(t *testing.T, cat *schema.Catalog, dialect keywords.SQLDialect, sql string) schema.LineageReport {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	r := schema.TraceColumnLineage(tree, cat)
	if r.Complete != (len(r.Diagnostics) == 0) {
		t.Errorf("%s: complete=%v with diagnostics %v", sql, r.Complete, r.Diagnostics)
	}
	for i, o := range r.Outputs {
		if o.Ordinal != i+1 || !o.Resolved && len(o.Inputs) != 0 {
			t.Errorf("%s: output %+v at %d", sql, o, i)
		}
	}
	return r
}

func TestTraceColumnLineage(t *testing.T) {
	const pg, my, ms, sf, bq, ch, ora, rs = keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer,
		keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectClickHouse, keywords.DialectOracle, keywords.DialectRedshift
	cat := columnLineageCatalog(t)
	for _, tc := range []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string
	}{
		{"filters are not inputs", pg, "SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id WHERE o.total > 1 GROUP BY u.id HAVING count(*) > 1 ORDER BY u.name",
			"id=users.id"},
		{"filters are not checked", pg, "SELECT id FROM users WHERE nope = 1", "id=users.id"},
		{"schemas", pg, "SELECT app.users.name, o.id, other.users.id FROM app.users, other.users, other.users o", "name=users.name, id=other.users.id, id=other.users.id"},

		// Wildcards.
		{"star", pg, "SELECT * FROM archived", "id=archived.id, name=archived.name"},
		{"star in order of FROM", pg, "SELECT 1 AS x, b.*, a.id FROM archived a CROSS JOIN orgs b", "x=, org_id=orgs.org_id, name=orgs.name, parent=orgs.parent, id=archived.id"},
		{"star of comma join", pg, "SELECT * FROM archived a, other.users", "id=archived.id, name=archived.name, id=other.users.id"},
		{"star over USING", pg, "SELECT * FROM archived a JOIN orders o USING (id)",
			"id=archived.id, name=archived.name, user_id=orders.user_id, total=orders.total, status=orders.status, day=orders.day"},
		{"star over USING, order differs", pg, "SELECT * FROM archived a JOIN users u USING (name)", ""},
		{"names over USING, order differs", pg, "SELECT d.name, d.parent FROM (SELECT * FROM archived JOIN orgs USING (name)) d", "name=archived.name, parent=orgs.parent"},
		{"derived table without LATERAL", pg, "SELECT (SELECT t FROM archived u, (SELECT u.id AS t) x) AS a FROM users u", "a=?"},
		{"correlated derived table", pg, "SELECT (SELECT t FROM archived a, (SELECT u.id AS t) x) AS a FROM users u", "a=users.id"},
		{"USING keeps qualified columns", pg, "SELECT u.org_id, g.org_id, org_id FROM users u LEFT JOIN orgs g USING (org_id)", "org_id=users.org_id, org_id=orgs.org_id, org_id=users.org_id"},
		{"RIGHT USING", pg, "SELECT org_id FROM users u RIGHT JOIN orgs g USING (org_id)", "org_id=orgs.org_id"},
		{"FULL USING", pg, "SELECT org_id FROM users u FULL JOIN orgs g USING (org_id)", "org_id=users.org_id+orgs.org_id"},
		{"NATURAL", pg, "SELECT * FROM (SELECT name, id FROM archived) a NATURAL JOIN orgs", "name=archived.name, id=archived.id, org_id=orgs.org_id, parent=orgs.parent"},
		{"join binds before comma", my, "SELECT * FROM other.users x, users a JOIN archived g USING (id)",
			"id=other.users.id, id=users.id, name=users.name, email=users.email, org_id=users.org_id, tags=users.tags, name=archived.name"},
		{"join group", my, "SELECT * FROM archived a JOIN (other.users x, orgs g) ON x.id = a.id",
			"id=archived.id, name=archived.name, id=other.users.id, org_id=orgs.org_id, name=orgs.name, parent=orgs.parent"},
		{"EXCLUDE and RENAME", sf, "SELECT * EXCLUDE (parent) RENAME (name AS org) FROM orgs", "org_id=orgs.org_id, org=orgs.name"},
		{"REPLACE", bq, "SELECT * EXCEPT (id) REPLACE (CONCAT(id, name) AS name) FROM archived", "name=archived.id+archived.name"},
		{"unknown order", pg, "SELECT * FROM other.loose", ""},
		{"names without order", pg, "SELECT d.a, count(DISTINCT b) FROM (SELECT * FROM other.loose) d", "a=other.loose.a, =other.loose.b"},
		{"unknown table", pg, "SELECT u.id, m.* FROM users u, missing m", ""},
		{"known column beside unknown table", pg, "SELECT email, x FROM users, missing", "email=users.email, x=?"},
		{"composite wildcard", pg, "SELECT (f(id)).* FROM users", ""},

		// Derived tables.
		{"derived", pg, "SELECT d.n || d.e AS x FROM (SELECT name AS n, email AS e FROM users WHERE id > 1) d", "x=users.name+users.email"},
		{"derived star", pg, "SELECT * FROM (SELECT * FROM archived) d", "id=archived.id, name=archived.name"},
		{"derived column list", pg, "SELECT b, name FROM (SELECT id, name FROM archived) d(b)", "b=archived.id, name=archived.name"},
		{"physical column list", pg, "SELECT a.x, y FROM archived AS a(x, y)", "x=archived.id, y=archived.name"},
		{"long column list", pg, "SELECT x FROM (SELECT id FROM users) d(x, y)", "x=?"},
		{"no alias", ora, "SELECT n FROM (SELECT name n FROM users)", "n=users.name"},
		{"implicit names", pg, "SELECT count, max, id FROM (SELECT count(*), max(total), id::text FROM orders) d", "count=, max=orders.total, id=orders.id"},
		{"unnamed output", pg, "SELECT d.x, d.y FROM (SELECT id AS x, id + 1 FROM users) d", "x=users.id, y=?"},
		{"duplicate output", pg, "SELECT d.id FROM (SELECT u.id, o.id FROM users u, orders o) d", "id=?"},
		{"not lateral", pg, "SELECT d.x FROM users u, (SELECT u.id AS x) d", "x=?"},
		{"lateral", pg, "SELECT d.x FROM users u, LATERAL (SELECT u.name || o.status AS x FROM orders o WHERE o.user_id = u.id) d", "x=users.name+orders.status"},
		{"apply", ms, "SELECT v.k, d.t FROM users u CROSS APPLY (VALUES (u.id), (u.org_id)) v(k) OUTER APPLY (SELECT TOP 1 o.total AS t FROM orders o) d", "k=users.id+users.org_id, t=orders.total"},
		{"values", pg, "SELECT column1, b FROM (VALUES (1, 2)) x, (VALUES (1, 2)) y(a, b)", "column1=, b="},
		{"values star", pg, "SELECT * FROM (VALUES (1, 2)) y(a, b)", "a=, b="},

		// CTEs.
		{"cte", pg, "WITH a AS (SELECT id, name FROM users), b AS (SELECT a.id, upper(a.name) AS n FROM a) SELECT b.n, b.id FROM b", "n=users.name, id=users.id"},
		{"cte column list", pg, "WITH a(x, y) AS (SELECT id, name FROM users) SELECT * FROM a", "x=users.id, y=users.name"},
		{"cte hides table", pg, "WITH orders AS (SELECT name AS total FROM users) SELECT total, o.total FROM orders, app.orders o", "total=?, total=orders.total"},
		{"cte in subquery", pg, "SELECT x FROM (WITH a AS (SELECT name AS x FROM users) SELECT x FROM a) d", "x=users.name"},
		{"unused cte is ignored", pg, "WITH a AS (SELECT nope FROM missing) SELECT id FROM users", "id=users.id"},
		{"cte named like its table", pg, "WITH users AS (SELECT id, upper(name) AS name FROM users) SELECT name FROM users", "name=users.name"},
		{"set operation without RECURSIVE", pg, "WITH archived AS (SELECT id, name FROM archived UNION ALL SELECT org_id, name FROM orgs) SELECT * FROM archived",
			"id=archived.id+orgs.org_id, name=archived.name+orgs.name"},
		{"recursive", pg, `WITH RECURSIVE t(id, up, path) AS (
			SELECT org_id, parent, name FROM orgs
			UNION ALL SELECT g.org_id, t.id, t.path || g.org_id FROM orgs g JOIN t ON g.parent = t.id) SELECT * FROM t`,
			"id=orgs.org_id, up=orgs.parent+orgs.org_id, path=orgs.name+orgs.org_id"},
		{"recursive through several rounds", pg, `WITH RECURSIVE t(a, b, c, d) AS (
			SELECT 1, 2, 3, id FROM users UNION SELECT b, c, d, d FROM t) SELECT a, b, c FROM t`, "a=users.id, b=users.id, c=users.id"},
		{"recursion without the keyword", ms, `WITH t AS (SELECT org_id AS id, name FROM orgs UNION ALL
			SELECT g.org_id, t.name + g.name FROM orgs g JOIN t ON g.parent = t.id) SELECT id, name FROM t`, "id=orgs.org_id, name=orgs.name"},
		{"recursion or outer table", ms, `WITH archived AS (SELECT org_id AS id, name FROM orgs UNION ALL
			SELECT org_id, archived.name FROM archived, orgs) SELECT id, name FROM archived`, "id=orgs.org_id, name=?"},
		{"later cte", pg, "WITH RECURSIVE a AS (SELECT id FROM b), b AS (SELECT id FROM users) SELECT id FROM a", "id=?"},
		{"later cte without RECURSIVE", pg, "WITH w AS (SELECT id, 1 AS one FROM users), users AS (SELECT id FROM orders) SELECT id, one, (SELECT max(id) FROM users) AS top FROM w",
			"id=?, one=, top=orders.id"},
		{"later cte named in a nested query", pg, "WITH w AS (SELECT z.id FROM (WITH v AS (SELECT id FROM users) SELECT id FROM v) z), users AS (SELECT id FROM orders) SELECT id FROM w", "id=?"},
		{"earlier cte and own name", pg, "WITH a AS (SELECT id FROM orders), users AS (SELECT u.id FROM users u, a) SELECT id FROM users", "id=users.id"},
		{"search and cycle", pg, `WITH RECURSIVE t AS (SELECT org_id, parent FROM orgs UNION ALL SELECT g.org_id, g.parent FROM orgs g, t)
			SEARCH DEPTH FIRST BY org_id SET ord CYCLE parent SET is_cycle USING path SELECT ord, is_cycle, path FROM t`,
			"ord=orgs.org_id, is_cycle=orgs.parent, path=orgs.parent"},
		{"scalar WITH", ch, "WITH total * 2 AS twice SELECT twice + 1 AS x FROM orders", "x=orders.total"},
		{"data-modifying cte", pg, "WITH d AS (DELETE FROM users RETURNING id) SELECT id FROM d", "id=?"},

		// Set operations.
		{"union", pg, "SELECT id, name FROM users UNION SELECT id, status FROM orders UNION ALL SELECT 1, 'x'", "id=users.id+orders.id, name=users.name+orders.status"},
		{"intersect", pg, "SELECT id FROM users INTERSECT SELECT id FROM orders", "id=users.id+orders.id"},
		{"except", pg, "SELECT id FROM users EXCEPT SELECT id FROM orders", "id=users.id"},
		{"minus", ora, "SELECT id FROM users MINUS SELECT id FROM orders", "id=users.id"},
		{"union star", pg, "SELECT * FROM archived UNION ALL SELECT id, email FROM users", "id=archived.id+users.id, name=archived.name+users.email"},
		{"union by name", bq, "SELECT id, name FROM users UNION ALL BY NAME SELECT status AS name, id FROM orders", "id=users.id+orders.id, name=users.name+orders.status"},
		{"union by name of a list", bq, "SELECT id, name FROM users UNION ALL BY NAME ON (id) SELECT status AS name, id FROM orders", ""},
		{"union by name with other columns", sf, "SELECT id, name FROM users UNION ALL BY NAME SELECT id, status FROM orders", ""},
		{"pipe query", bq, "FROM users |> SELECT id", ""},
		{"pipe query in FROM", bq, "SELECT 1 AS a, p.id FROM (FROM users |> WHERE id > 1) AS p", "a=, id=?"},
		{"pipe query as an operand", bq, "SELECT (FROM users |> SELECT id) AS a, id FROM orders", "a=?, id=orders.id"},
		{"method of a column", ms, "SELECT u.name.STAsText() AS a, u.name.STDistance(id).x AS b FROM users u", "a=users.name, b=users.name+users.id"},
		{"method or schema", ms, "SELECT name.f(id) AS a, u.f() AS b, dbo.f(id) AS c FROM users u", "a=?, b=?, c=users.id"},
		{"package function on an unknown table", ora, "SELECT dbms_lob.getlength('x') AS a, m.f() AS b FROM missing m", "a=, b=?"},
		{"method of a lambda parameter", ch, "SELECT arrayMap(x -> x.f(), tags) AS a FROM users", "a=users.tags"},
		{"USING alias", pg, "SELECT x.org_id, u.id FROM users u JOIN orgs o USING (org_id) AS x", "org_id=users.org_id, id=users.id"},
		{"type test", ora, "SELECT CASE WHEN o.status IS OF (TYPE id) THEN 1 END AS a FROM orders o", "a=orders.status"},
		{"typed lambda", sf, "SELECT transform(tags, x INT -> x + id) AS a FROM users", "a=users.tags+users.id"},
		{"typed lambda list", sf, "SELECT reduce(tags, 0, (acc INT, x INT) -> acc + x + id) AS a FROM users", "a=users.tags+users.id"},
		{"index of an unnested object", rs, "SELECT u.id, i FROM users u, u.tags AS g AT i", "id=users.id, i=?"},
		{"WITH expression", bq, "SELECT WITH(a AS id, a + 1) AS b, id FROM users", "b=?, id=users.id"},
		{"union in FROM", pg, "SELECT d.k FROM (SELECT id AS k FROM users UNION SELECT user_id FROM orders) d", "k=users.id+orders.user_id"},
		{"different arity", pg, "SELECT id FROM users UNION SELECT id, name FROM archived", ""},
		{"WITH over the operation", pg, "WITH a AS (SELECT id FROM users) (SELECT id FROM a) UNION SELECT id FROM a", "id=users.id"},
		{"WITH inside an operand", pg, "(WITH users AS (SELECT id FROM orders) SELECT id FROM users) UNION SELECT id FROM users", "id=orders.id+users.id"},
		{"values query", pg, "VALUES (1, 2)", "=, ="},

		// Functions and other expressions.
		{"functions", pg, "SELECT coalesce(name, email, 'x') AS a, lower(upper(name)), now(), current_date FROM users", "a=users.name+users.email, =users.name, =, ="},
		{"count", pg, "SELECT count(*), count(id), count(DISTINCT status) FROM orders", "=, =orders.id, =orders.status"},
		{"aggregate clauses", pg, "SELECT string_agg(name, ',' ORDER BY id) FILTER (WHERE org_id > 1) AS s FROM users", "s=users.name+users.org_id+users.id"},
		{"window", pg, "SELECT sum(total) OVER (PARTITION BY user_id ORDER BY day) AS w, rank() OVER w AS r FROM orders WINDOW v AS (PARTITION BY status), w AS (v ORDER BY id)",
			"w=orders.total+orders.user_id+orders.day, r=orders.status+orders.id"},
		{"case", pg, "SELECT CASE WHEN status = 'x' THEN total ELSE day END AS c FROM orders", "c=orders.status+orders.total+orders.day"},
		{"predicates as values", pg, "SELECT total BETWEEN id AND day AS a, status IN ('x', 'y') AS b, status IS NULL AS c, NOT total > 1 AS d FROM orders",
			"a=orders.total+orders.id+orders.day, b=orders.status, c=orders.status, d=orders.total"},
		{"keyword forms", pg, "SELECT extract(day FROM day), trim(both 'x' FROM status), substring(status FROM 1 FOR total), CAST(total AS TEXT) AS t, day::int, day AT TIME ZONE 'UTC' AS z FROM orders",
			"=orders.day, =orders.status, =orders.status+orders.total, t=orders.total, =orders.day, z=orders.day"},
		{"date part first", sf, "SELECT DATE_TRUNC(month, total), DATEDIFF(day, id, total), DATEADD(day, 1, id) FROM orders", "=orders.total, =orders.id+orders.total, =orders.id"},
		{"date part last", bq, "SELECT DATE_TRUNC(total, WEEK(MONDAY)), DATE_DIFF(id, total, DAY) FROM orders", "=orders.total, =orders.id+orders.total"},
		{"date part or column", bq, "SELECT DATE_TRUNC(day, MONTH), DATE_TRUNC('month', day), DATE_TRUNC(day, DAY) FROM orders", "=orders.day, =orders.day, =orders.day"},
		{"type names", ms, "SELECT CONVERT(VARCHAR(10), total), CONVERT(DATE, day), TRY_CONVERT(INT, status) FROM orders", "=orders.total, =orders.day, =orders.status"},
		{"scalar subquery", pg, "SELECT (SELECT max(o.total) + u.id FROM orders o WHERE o.user_id = u.org_id) AS m FROM users u", "m=orders.total+users.id"},
		{"correlated bare name", pg, "SELECT (SELECT max(total + org_id) FROM orders) AS m FROM users", "m=orders.total+users.org_id"},
		{"IN subquery", pg, "SELECT id IN (SELECT user_id FROM orders WHERE total > 1) AS buys FROM users", "buys=users.id+orders.user_id"},
		{"EXISTS", pg, "SELECT id, EXISTS (SELECT 1 FROM orders) AS e FROM users", "id=users.id, e=?"},
		{"whole row", pg, "SELECT to_json(a), a FROM archived a", "=archived.id+archived.name, a=archived.id+archived.name"},
		{"field of a row", pg, "SELECT (a).name, (tags).x FROM archived a, users", "=archived.name, =users.tags"},
		{"row wildcard", sf, "SELECT OBJECT_CONSTRUCT(*) AS o, COUNT(a.*) FROM archived a", "o=archived.id+archived.name, =archived.id+archived.name"},
		{"struct field", bq, "SELECT tags.a, u.tags.a.b FROM users u", "a=users.tags, b=users.tags"},
		{"lambda", ch, "SELECT arrayMap(x -> x + org_id, tags) AS m, arrayMap((id, y) -> id + y, tags, tags) AS n FROM users", "m=users.org_id+users.tags, n=users.tags"},
		{"json path", sf, "SELECT tags:a.b::string AS j FROM users", "j=users.tags"},
		{"variables", ms, "SELECT @v, @@ROWCOUNT, GETDATE() FROM users", "=, @@ROWCOUNT=, ="},

		// Table functions.
		{"unnest", pg, "SELECT u.id, tag, t.tag FROM users u, unnest(u.tags) AS t(tag)", "id=users.id, tag=users.tags, tag=users.tags"},
		{"unnest alias", bq, "SELECT x, x.y, o FROM users, UNNEST(tags) AS x WITH OFFSET AS o", "x=users.tags, y=users.tags, o=users.tags"},
		{"flatten", sf, "SELECT f.value:x::int AS v, index FROM users u, LATERAL FLATTEN(input => u.tags) f", "v=users.tags, index=users.tags"},
		{"series", pg, "SELECT * FROM generate_series(1, 3) AS n", "n="},
		{"unknown table function", pg, "SELECT f.x, id FROM users, my_rows(id) f", "x=?, id=users.id"},
		{"array join", ch, "SELECT id, tag FROM users ARRAY JOIN tags AS tag", "id=users.id, tag=users.tags"},
		{"pivot", ms, "SELECT p.x FROM orders PIVOT (SUM(total) FOR status IN ([x])) p", "x=?"},

		// Names that dialects bind differently.
		{"lateral alias", sf, "SELECT total + 1 AS more, more * 2 AS twice FROM orders", "more=orders.total, twice=orders.total"},
		{"alias and column agree", pg, "SELECT upper(name) AS name, name || '!' AS loud FROM users", "name=users.name, loud=users.name"},
		{"alias and column differ", pg, "SELECT email AS name, name || '!' AS loud FROM users", "name=users.email, loud=?"},
		{"assignment", ms, "SELECT total = SUM(id), day = day + 1, x = day FROM orders", "=?, =orders.day, x=orders.day"},
		{"ambiguous column", pg, "SELECT id FROM users, orders", "id=?"},
		{"ambiguous alias", pg, "SELECT u.id FROM users u, orders u", "id=?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := traceColumns(t, cat, tc.dialect, tc.sql)
			if got := describe(r); got != tc.want {
				t.Errorf("%s\n got %s\nwant %s\n%v", tc.sql, got, tc.want, r.Diagnostics)
			}
		})
	}
}

func TestTraceColumnLineageDiagnostics(t *testing.T) {
	cat := columnLineageCatalog(t)
	for _, tc := range []struct{ sql, severity, want string }{
		{"SELECT id,\n nope FROM users", "error", `2:2 output 2: column "nope" does not exist in any referenced table`},
		{"SELECT x.id FROM users", "error", `1:8 output 1: table or alias "x" is not referenced in FROM clause`},
		{"SELECT d.a FROM (SELECT u.nope AS a FROM users u) d", "error", `1:25 output 1: column "nope" does not exist in table "u"`},
		{"SELECT * FROM missing", "error", `0:0 lineage incomplete: table "missing" does not exist in schema`},
		{"SELECT 1, EXISTS (SELECT 1)", "warning", "1:11 output 2: EXISTS depends on rows, not on column values"},
		{"SELECT 1; SELECT 2", "warning", "0:0 lineage incomplete: expected a catalog and one query"},
		{"DELETE FROM users", "warning", "0:0 lineage incomplete: expected a query"},
	} {
		r := traceColumns(t, cat, keywords.DialectPostgreSQL, tc.sql)
		if len(r.Diagnostics) != 1 {
			t.Errorf("%s: %+v", tc.sql, r)
			continue
		}
		d := r.Diagnostics[0]
		if got := fmt.Sprintf("%d:%d %s", d.Line, d.Column, d.Message); got != tc.want || d.Severity != tc.severity {
			t.Errorf("%s\n got %s (%s)\nwant %s (%s)", tc.sql, got, d.Severity, tc.want, tc.severity)
		}
	}
}

// Every query that the older function completes must have the same report.
func TestTraceColumnLineageMatchesNested(t *testing.T) {
	cat := nestedCatalog()
	for _, sql := range []string{
		nestedSQL,
		"SELECT id FROM users",
		"SELECT o.price + (u.ID * o.Price) AS k, (u.id) AS k, -o.price/2, 42 FROM USERS AS u LEFT JOIN Orders o ON o.id=u.id",
		`SELECT a."key.x", b.id FROM (SELECT a.id AS "key.x" FROM (SELECT id FROM users) a) a JOIN (SELECT id FROM orders) b ON a."key.x"=b.id`,
	} {
		tree := nestedAST(t, sql)
		old, got := schema.TraceNestedSelectDependencies(tree, cat), schema.TraceColumnLineage(tree, cat)
		if !old.Complete || !reflect.DeepEqual(got, old.LineageReport) {
			t.Errorf("%s\n got %+v\nwant %+v", sql, got, old.LineageReport)
		}
	}
}

func TestTraceColumnLineageBorrowed(t *testing.T) {
	const sql = `WITH a AS (SELECT * FROM users) SELECT x.id, y.id, (SELECT max(name) FROM a) FROM a x JOIN a y ON x.id = y.id`
	cat := columnLineageCatalog(t)
	tree := nestedAST(t, sql)
	want := schema.TraceColumnLineage(tree, cat)
	if !want.Complete {
		t.Fatal(want.Diagnostics)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := schema.TraceColumnLineage(tree, cat)
			if !reflect.DeepEqual(r, want) {
				t.Error("result changed")
				return
			}
			r.Outputs[0].Inputs[0].Name = "changed"
			if r.Outputs[1].Inputs[0].Name != "id" {
				t.Error("outputs share an input list")
			}
		})
	}
	wg.Wait()
	if !reflect.DeepEqual(cat, columnLineageCatalog(t)) || !reflect.DeepEqual(tree, nestedAST(t, sql)) {
		t.Error("modified borrowed inputs")
	}
}

// Hand-built trees can hold cycles, shared nodes and nil pointers.
func TestTraceColumnLineageMalformed(t *testing.T) {
	cat := columnLineageCatalog(t)
	incomplete := func(name string, stmt ast.Statement) {
		t.Helper()
		if r := schema.TraceColumnLineage(&ast.AST{Statements: []ast.Statement{stmt}}, cat); r.Complete || len(r.Diagnostics) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, r := range []schema.LineageReport{
		schema.TraceColumnLineage(nil, cat), schema.TraceColumnLineage(&ast.AST{}, cat), schema.TraceColumnLineage(nestedAST(t, "SELECT 1"), nil),
	} {
		if r.Complete || len(r.Diagnostics) != 1 {
			t.Errorf("missing argument: %+v", r)
		}
	}
	incomplete("nil statement", nil)
	incomplete("nil SELECT", (*ast.SelectStatement)(nil))
	incomplete("filtered wildcard", &ast.SelectStatement{From: []ast.TableReference{{Name: "users"}},
		Columns: []ast.Expression{&ast.BinaryExpression{Left: &ast.Identifier{Name: "*"}, Operator: "LIKE", Right: &ast.LiteralValue{Value: "n%", Type: "string"}}}})
	incomplete("nil set operation", (*ast.SetOperation)(nil))
	incomplete("empty set operation", &ast.SetOperation{Operator: "UNION"})

	from := []ast.TableReference{{Name: "users"}}
	id := &ast.Identifier{Name: "id"}
	paren := &ast.ParenthesizedExpression{}
	paren.Expr = paren
	lambda := &ast.BinaryExpression{Operator: "->", Lambda: true, Left: id}
	lambda.Right = lambda
	var shared ast.Expression = id
	for range 40 {
		shared = &ast.BinaryExpression{Left: shared, Operator: "+", Right: shared}
	}
	for i, e := range []ast.Expression{
		nil, (*ast.Identifier)(nil), (*ast.FunctionCall)(nil), (*ast.StarExpression)(nil), (*ast.AliasedExpression)(nil),
		(*ast.CaseExpression)(nil), &ast.Identifier{}, &ast.StarExpression{}, &ast.AliasedExpression{Alias: "x"},
		&ast.FunctionCall{Name: "f", Arguments: []ast.Expression{nil}}, &ast.SubqueryExpression{Subquery: (*ast.SelectStatement)(nil)},
		&ast.FunctionCall{Name: "f", Over: &ast.WindowSpec{Name: "missing"}},
		paren, lambda, shared,
	} {
		incomplete(fmt.Sprintf("expression %d", i), &ast.SelectStatement{Columns: []ast.Expression{e}, From: from})
	}

	loop := &ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Alias: "d"}}}
	loop.From[0].Subquery = loop
	incomplete("cyclic FROM", loop)
	op := &ast.SetOperation{Operator: "UNION", Right: loop}
	op.Left = op
	incomplete("cyclic UNION", op)
	group := &ast.JoinGroup{Tables: []ast.TableReference{{Modifiers: &ast.TableModifiers{}}}}
	group.Tables[0].Modifiers.Group = group
	incomplete("cyclic join group", &ast.SelectStatement{Columns: []ast.Expression{id}, From: group.Tables})

	// The columns double at each level.
	star := []ast.Expression{&ast.Identifier{Name: "*"}, &ast.Identifier{Name: "*"}}
	wide := &ast.SelectStatement{Columns: star, From: from}
	for range 40 {
		wide = &ast.SelectStatement{Columns: star, From: []ast.TableReference{{Subquery: wide, Alias: "d"}}}
	}
	incomplete("exploding wildcard", wide)

	cat.Schemas["app"].Tables["users"].Columns["id"] = nil
	incomplete("nil column", &ast.SelectStatement{Columns: []ast.Expression{id}, From: from})
	cat.Schemas["app"].Tables["users"] = nil
	incomplete("nil table", &ast.SelectStatement{Columns: []ast.Expression{id}, From: from})
	cat.Schemas["app"] = nil
	incomplete("nil schema", &ast.SelectStatement{Columns: []ast.Expression{id}, From: from})
}

func TestOrderedColumns(t *testing.T) {
	names := func(table *schema.Table) string {
		cols, ok := table.OrderedColumns()
		if !ok {
			return "unknown"
		}
		var out []string
		for _, c := range cols {
			out = append(out, c.Name)
		}
		return strings.Join(out, " ")
	}
	table := schema.NewTable("t")
	for _, name := range []string{"c", "a", "b"} {
		table.AddColumn(&schema.Column{Name: name})
	}
	check := func(what string, table *schema.Table, want string) {
		t.Helper()
		if got := names(table); got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	check("added", table, "c a b")
	table.AddColumn(&schema.Column{Name: "A"})
	check("replaced", table, "c A b")

	// Two shallow copies must not write to one order slice.
	one, two := *table, *table
	one.Columns, two.Columns = map[string]*schema.Column{}, map[string]*schema.Column{}
	for k, c := range table.Columns {
		one.Columns[k], two.Columns[k] = c, c
	}
	one.AddColumn(&schema.Column{Name: "x"})
	two.AddColumn(&schema.Column{Name: "y"})
	check("first copy", &one, "c A b x")
	check("second copy", &two, "c A b y")
	check("original", table, "c A b")

	delete(table.Columns, "c")
	check("deleted", table, "A b")
	table.AddColumn(&schema.Column{Name: "c"})
	check("added again", table, "A b c")
	table.Columns["d"] = &schema.Column{Name: "d"}
	check("map write", table, "unknown")
	check("empty", schema.NewTable("t"), "")

	for _, tc := range []struct{ alter, want string }{
		{"ADD COLUMN d INT", "a b c d"},
		{"ADD COLUMN d INT FIRST", "d a b c"},
		{"ADD COLUMN d INT AFTER a", "a d b c"},
		{"DROP COLUMN b", "a c"},
		{"RENAME COLUMN a TO z", "z b c"},
		{"MODIFY COLUMN c BIGINT FIRST", "c a b"},
		{"MODIFY COLUMN a BIGINT", "a b c"},
		{"CHANGE COLUMN a z BIGINT", "z b c"},
		{"CHANGE COLUMN a z BIGINT AFTER b", "b z c"},
	} {
		s, err := schema.LoadFromDDL("CREATE TABLE t (a INT, b INT, c INT); ALTER TABLE t " + tc.alter)
		if err != nil {
			t.Errorf("%s: %v", tc.alter, err)
			continue
		}
		loaded, _ := s.GetTable("t")
		check(tc.alter, loaded, tc.want)
	}
}
