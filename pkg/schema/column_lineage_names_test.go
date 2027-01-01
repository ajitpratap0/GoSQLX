// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Each case has its own tables, because names that differ only in case, or
// the current schema, decide the answer. An empty string means a report
// without outputs.
func TestTraceColumnLineageDDL(t *testing.T) {
	const pg, my, sf, dk = keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSnowflake, keywords.DialectDuckDB
	const ab = "CREATE TABLE a (x INT); CREATE TABLE b (y INT);"
	for _, tc := range []struct {
		dialect        keywords.SQLDialect
		ddl, sql, want string
	}{
		// Names that differ only in case.
		{pg, `CREATE TABLE foo (x INT); CREATE TABLE "Foo" (x INT)`, "SELECT x FROM foo", "x=?"},
		{pg, `CREATE TABLE a (x INT, "X" INT)`, `SELECT x, "X" FROM a`, "x=?, X=?"},
		{pg, `CREATE TABLE a (x INT, "X" INT)`, "SELECT * FROM a", ""},
		{pg, `CREATE TABLE s.t (x INT); CREATE TABLE "S".t (x INT)`, `SELECT "S".t.x FROM "S".t`, "x=?"},
		{pg, "CREATE TABLE App.t (x INT); CREATE TABLE app.u (x INT)", "SELECT t.x FROM app.t", "x=App.t.x"},
		{pg, `CREATE TABLE "Foo" (x INT)`, `SELECT x FROM "Foo"`, "x=default.Foo.x"},
		{pg, ab, `WITH "Foo" AS (SELECT x AS k FROM a), foo AS (SELECT y AS k FROM b) SELECT k FROM "Foo"`, "k=?"},
		{pg, ab, `WITH "Foo" AS (SELECT x AS k FROM a) SELECT k FROM "Foo"`, "k=default.a.x"},
		{pg, ab, `WITH "A" AS (SELECT y AS x FROM b) SELECT x FROM a`, "x=?"},
		{pg, ab, "WITH A AS (SELECT y AS x FROM b) SELECT x FROM a", "x=default.b.y"},
		{pg, "CREATE TABLE a (x INT); CREATE TABLE b (x INT)", `SELECT (SELECT "A".x FROM b AS a LIMIT 1) AS z FROM a AS "A"`, "z=?"},
		{pg, "CREATE TABLE a (x INT); CREATE TABLE b (x INT)", `SELECT (SELECT a.x FROM b AS a LIMIT 1) AS z FROM a AS "A"`, "z=default.b.x"},
		{pg, `CREATE TABLE a ("X" INT); CREATE TABLE b (x INT)`, `SELECT (SELECT "X" FROM b LIMIT 1) AS z FROM a`, "z=?"},
		{pg, "CREATE TABLE a (k INT, x INT, y INT)", `SELECT sum(y) OVER "W" AS s FROM a WINDOW w AS (PARTITION BY k), "W" AS (PARTITION BY x)`, "s=?"},
		{pg, `CREATE TABLE a ("Key" INT, x INT); CREATE TABLE b (key INT, y INT)`, "SELECT * FROM a NATURAL JOIN b", ""},
		{pg, `CREATE TABLE a ("K" INT, x INT); CREATE TABLE b ("K" INT, k INT)`, `SELECT * FROM a JOIN b USING ("K")`, ""},
		{sf, ab, `SELECT x AS "A" FROM a UNION ALL BY NAME SELECT y AS "a" FROM b`, ""},

		// The schema of a table.
		{pg, `CREATE TABLE s.t (x INT); CREATE TABLE "s.t" (y INT)`, "SELECT * FROM s.t", "x=s.t.x"},
		{pg, `CREATE TABLE s.t (x INT); CREATE TABLE "s.t" (y INT)`, `SELECT * FROM "s.t"`, "y=default.s.t.y"},
		{pg, "CREATE TABLE s.t (x INT); CREATE TABLE d.t (x INT)", "SELECT x FROM t", "x=?"},
		{pg, "CREATE TABLE s.t (x INT); CREATE TABLE d.u (x INT)", "SELECT x FROM t", "x=s.t.x"},
		{my, "USE s; CREATE TABLE t (x INT); USE d; CREATE TABLE t (x INT)", "SELECT x FROM t", "x=d.t.x"},
		{my, "USE s; CREATE TABLE t (x INT); USE d; CREATE TABLE t (x INT); USE s; ALTER TABLE t ADD y INT", "SELECT * FROM t", "x=s.t.x, y=s.t.y"},
		{my, "USE s; CREATE TABLE s.t (x INT); CREATE TABLE u (y INT)", "SELECT x, y FROM t, s.u", "x=s.t.x, y=s.u.y"},

		// Names that a query or a dialect makes up.
		{pg, "CREATE TABLE a (x INT, y INT[])", "SELECT (SELECT x FROM unnest(a.y) AS u(y) LIMIT 1) AS z FROM a", "z=?"},
		{pg, "CREATE TABLE a (x INT, y INT[])", "SELECT (SELECT max(v) FROM unnest(a.y) AS u(v)) AS z FROM a", "z=default.a.y"},
		{dk, ab, "SELECT (SELECT abs FROM (SELECT abs(y) FROM b) d LIMIT 1) AS z FROM a AS q(abs)", "z=?"},
		{pg, ab, "SELECT abs FROM (SELECT abs(y) FROM b) d", "abs=default.b.y"},
		{pg, "CREATE TABLE a (x INT); CREATE TABLE b (abs INT, y INT)", "SELECT abs FROM (SELECT abs(x) FROM a) AS d NATURAL JOIN b", "abs=?"},
		{pg, "CREATE TABLE a (x INT); CREATE TABLE b (abs INT, y INT)", "SELECT * FROM (SELECT abs(x) FROM a) AS d JOIN b USING (abs)", ""},
		{dk, "CREATE TABLE a (x INT)", "SELECT (SELECT col0 FROM (VALUES (9)) d) AS z FROM a AS q(col0)", "z=?"},
		{pg, "CREATE TABLE a (x INT)", "SELECT column1 FROM (VALUES (9)) d", "column1="},

		// Keywords that can be columns.
		{pg, "CREATE TABLE a (day TEXT, d TIMESTAMP)", "SELECT date_part(day, d) AS p FROM a", "p=?"},
		{pg, "CREATE TABLE a (dow TEXT, d TIMESTAMP)", "SELECT date_part('day', d) AS p FROM a", "p=default.a.d"},
		{pg, `CREATE TABLE a ("current_schema" TEXT)`, "SELECT current_schema AS n FROM a", "n=?"},
		{pg, "CREATE TABLE a (level INT)", "SELECT level AS n FROM a", "n=default.a.level"},

		// The type of a joined column.
		{pg, "CREATE TABLE a (k INT, x INT); CREATE TABLE b (k NUMERIC, y INT)", "SELECT k, x FROM a JOIN b USING (k)", "k=?, x=default.a.x"},
		{pg, "CREATE TABLE a (k INT, x INT); CREATE TABLE b (k NUMERIC, y INT)", "SELECT k FROM a LEFT JOIN b USING (k)", "k=default.a.k"},
		{pg, "CREATE TABLE a (k INTEGER); CREATE TABLE b (k INT)", "SELECT k FROM a JOIN b USING (k)", "k=default.a.k"},

		// Several arrays, and structs behind an expression.
		{pg, "CREATE TABLE a (x INT[], y INT[])", "SELECT u.u, u.v FROM a CROSS JOIN UNNEST(a.x, a.y) AS u(u, v)", "u=default.a.x, v=default.a.y"},
		{pg, "CREATE TABLE a (x INT[], y INT[])", "SELECT u.u FROM a CROSS JOIN UNNEST(a.x, a.y) AS u(u)", "u=?"},
		{dk, "CREATE TABLE a (x INT, y INT)", "SELECT unnest(CASE WHEN x > 0 THEN {'one': x} ELSE {'one': y} END) FROM a", ""},
		{dk, "CREATE TABLE a (x INT, y INT)", "SELECT unnest(coalesce(NULL, {'one': x})) FROM a", ""},
		{dk, "CREATE TABLE a (x INT, y INT)", "SELECT unnest((SELECT {'one': x})) FROM a", ""},

		// The right side of EXCEPT only removes rows.
		{pg, "CREATE TABLE a (x INT); CREATE TABLE b (y INT[])", "SELECT x FROM a EXCEPT SELECT u.* FROM b CROSS JOIN UNNEST(b.y) AS u(v)", "x=default.a.x"},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.ddl, tc.dialect)
		if err != nil {
			t.Errorf("%s: %v", tc.ddl, err)
			continue
		}
		// The order of map entries must not decide the answer.
		for range 4 {
			cat, err := schema.LoadCatalogFromAST(tree)
			if err != nil {
				t.Fatal(err)
			}
			r := traceColumns(t, cat, tc.dialect, tc.sql)
			if got := describe(r); got != tc.want {
				t.Errorf("%s\n%s\n got %s\nwant %s\n%v", tc.ddl, tc.sql, strings.ReplaceAll(got, "\n", " "), tc.want, r.Diagnostics)
				break
			}
		}
	}
}
