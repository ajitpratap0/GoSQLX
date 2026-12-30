// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler_test

import (
	"cmp"
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspile_BigQueryNames checks that quoted names reach BigQuery in
// backticks. BigQuery reads "x" as the text x, so a name left in double
// quotes changes the result without an error.
func TestTranspile_BigQueryNames(t *testing.T) {
	const (
		pg  = keywords.DialectPostgreSQL
		my  = keywords.DialectMySQL
		ma  = keywords.DialectMariaDB
		lit = keywords.DialectSQLite
		sf  = keywords.DialectSnowflake
		ora = keywords.DialectOracle
		ms  = keywords.DialectSQLServer
		ch  = keywords.DialectClickHouse
		rs  = keywords.DialectRedshift
	)
	tests := []struct {
		name     string
		from     keywords.SQLDialect
		in, want string
		// same is the source with its double-quoted strings in single quotes.
		// MySQL and MariaDB decide between string and name after parsing, so
		// the tree of in does not show the string yet.
		same string
	}{
		// Statements of the golden corpus that parsed as BigQuery with another meaning.
		{"mysql key", my, "select * from `cache` where `key` in ('a', 'b')", "SELECT * FROM cache WHERE `key` IN ('a', 'b')", ""},
		{"mysql hash in name", my, "SELECT '#' AS marker, `a#b` FROM t", "SELECT '#' AS marker, `a#b` FROM t", ""},
		{"mariadb hash in name", ma, "SELECT '#' AS marker, `a#b` FROM t", "SELECT '#' AS marker, `a#b` FROM t", ""},
		{"snowflake case-sensitive names", sf, `SELECT "id", "email" FROM "PUBLIC"."USERS" WHERE "email" = 'a@example.com' LIMIT 1`,
			"SELECT `id`, `email` FROM PUBLIC.USERS WHERE `email` = 'a@example.com' LIMIT 1", ""},
		{"sqlite orm filter", lit, `SELECT * FROM "users" WHERE "id" = ? AND "deleted_at" IS NULL`,
			"SELECT * FROM users WHERE `id` = ? AND `deleted_at` IS NULL", ""},
		{"sqlite name next to strings", lit, `SELECT * FROM t WHERE a = 'a''b' AND b = "c" AND c LIKE '%\_%' ESCAPE '\'`,
			"SELECT * FROM t WHERE a = 'a\\'b' AND b = `c` AND c LIKE '%\\\\_%' ESCAPE '\\\\'", ""},
		// Other sources and positions.
		{"postgresql aliases, tables, strings", pg, `SELECT "Order Date" AS "Day x", 'say "hi"' FROM "Sales"."Order Items" "O i"`,
			"SELECT `Order Date` AS `Day x`, 'say \"hi\"' FROM `Sales`.`Order Items` `O i`", ""},
		{"postgresql cte and window", pg, `WITH "Q x" AS (SELECT 1 AS "A b") SELECT sum("A b") OVER "W x" FROM "Q x" WINDOW "W x" AS (PARTITION BY "A b")`,
			"WITH `Q x` AS (SELECT 1 AS `A b`) SELECT sum(`A b`) OVER `W x` FROM `Q x` WINDOW `W x` AS (PARTITION BY `A b`)", ""},
		{"postgresql type name", pg, `SELECT x::"MyType" FROM t`, "SELECT CAST(x AS `MyType`) FROM t", ""},
		{"redshift", rs, `SELECT "userId" FROM t WHERE a = 'x'`, "SELECT `userId` FROM t WHERE a = 'x'", ""},
		{"oracle bare hash name", ora, `SELECT emp#, "Emp Id" FROM t`, "SELECT `emp#`, `Emp Id` FROM t", ""},
		{"sqlserver brackets", ms, `SELECT [a b], 'e' FROM [dbo].[T x] WHERE [q]]r] = 1`, "SELECT `a b`, 'e' FROM dbo.`T x` WHERE `q]r` = 1", ""},
		{"clickhouse", ch, "SELECT `c d` FROM t", "SELECT `c d` FROM t", ""},
		{"mariadb insert", ma, "INSERT INTO `t x` (`a b`) VALUES (\"v\")", "INSERT INTO `t x` (`a b`) VALUES ('v')",
			"INSERT INTO `t x` (`a b`) VALUES ('v')"},
		{"mysql update", my, "UPDATE `t x` SET `a b` = \"v\" WHERE `c d` = 1", "UPDATE `t x` SET `a b` = 'v' WHERE `c d` = 1",
			"UPDATE `t x` SET `a b` = 'v' WHERE `c d` = 1"},
		// Text that only looks like a name or a comment stays a string.
		{"mysql double-quoted string", my, "SELECT \"id\", \"a.b\", \"`c.d`\", \"x#y\" FROM t WHERE `k l` = 'it''s `e.f`'",
			"SELECT 'id', 'a.b', '`c.d`', 'x#y' FROM t WHERE `k l` = 'it\\'s `e.f`'",
			"SELECT 'id', 'a.b', '`c.d`', 'x#y' FROM t WHERE `k l` = 'it''s `e.f`'"},
		{"postgresql comment markers in strings", pg, `SELECT 'c#d', '--x', '/*y*/', '"id"' AS "Id" FROM t`,
			"SELECT 'c#d', '--x', '/*y*/', '\"id\"' AS `Id` FROM t", ""},
		{"comment markers in names", pg, `SELECT "a#b", "c--d", "e/*f", 'g' FROM t`, "SELECT `a#b`, `c--d`, `e/*f`, 'g' FROM t", ""},
		{"source comments", my, "SELECT `a b` -- it's \"x\"\n, 'c' /* `y.z` */ FROM t # `p.q`", "SELECT `a b` -- it's \"x\"\n, 'c' /* `y.z` */ FROM t # `p.q`", ""},
		// Paths keep one pair of backticks per part; a part is quoted on its own.
		{"qualified paths", pg, `SELECT "o i"."n x", s."f y"."g h" FROM "p-1"."ds"."my tab" AS "o i", "ds"."s" AS s`,
			"SELECT `o i`.`n x`, s.`f y`.`g h` FROM `p-1`.ds.`my tab` `o i`, ds.s s", ""},
		{"struct fields", pg, `SELECT (s)."f y", (s."r t")."g", (s).h FROM t`, "SELECT (s).`f y`, (s.`r t`).`g`, (s).h FROM t", ""},
		{"unicode name", pg, `SELECT "–é日本 x" FROM t`, "SELECT `–é日本 x` FROM t", ""},
		// Names that differ only in letter case keep their spelling. BigQuery may
		// match them to the same column; telling them apart needs the schema.
		{"case-only difference", pg, `SELECT "Id", id, x AS "N", y AS "n" FROM t`, "SELECT `Id`, id, x AS `N`, y AS n FROM t", ""},
		// String text with name, escape and quote characters before a name.
		{"backslash ends a string", pg, `SELECT 'C:\', '` + "`a.b`" + `', "x y" FROM t`, "SELECT 'C:\\\\', '`a.b`', `x y` FROM t", ""},
		{"escape string", pg, `SELECT E'a\'` + "`b.c`" + `', "x y" FROM t`, "SELECT 'a\\'`b.c`', `x y` FROM t", ""},
		{"dollar-quoted string", pg, `SELECT $$it's ` + "`a.b`" + `$$, "x y" FROM t`, "SELECT 'it\\'s `a.b`', `x y` FROM t", ""},
		{"oracle q string", ora, `SELECT q'[it's ` + "`a.b`" + `]', "x y" FROM t`, "SELECT 'it\\'s `a.b`', `x y` FROM t", ""},
		{"quote and comment characters as names", pg, `SELECT 'a' AS "''", 'b' AS "/*", 'c' AS "--" FROM t`,
			"SELECT 'a' AS `''`, 'b' AS `/*`, 'c' AS `--` FROM t", ""},
		{"json path string", my, "SELECT JSON_EXTRACT(d, '$.\"a.b\"'), `x y` FROM t", "SELECT JSON_EXTRACT(d, '$.\"a.b\"'), `x y` FROM t", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := transpiler.Transpile(tt.in, tt.from, keywords.DialectBigQuery)
			if err != nil {
				t.Fatalf("Transpile: %v", err)
			}
			if got != tt.want {
				t.Fatalf("Transpile\n got %s\nwant %s", got, tt.want)
			}
			if diff := meaningDiff(meaning(t, cmp.Or(tt.same, tt.in), tt.from), meaning(t, got, keywords.DialectBigQuery)); diff != "" {
				t.Errorf("BigQuery reads %s differently: %s", got, diff)
			}
		})
	}
}

// TestTranspile_BigQueryRefusals checks the operators BigQuery has no spelling
// for, and the names GoSQLX does not carry over because it cannot show that
// BigQuery reads them the same way (see bigQueryNameProblem).
func TestTranspile_BigQueryRefusals(t *testing.T) {
	const pg, my, ms = keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer
	tests := []struct {
		name     string
		from     keywords.SQLDialect
		in, want string
	}{
		{"path as text", pg, `SELECT data->'user'->>'name' AS name, data #>> '{address,city}' AS city FROM events`, "operator #>> has no equivalent"},
		{"path", pg, `SELECT * FROM events WHERE data #> '{a,b}' = '1'::jsonb`, "operator #> has no equivalent"},
		{"delete path", pg, `SELECT data #- '{a,b}' AS removed FROM users`, "operator #- has no equivalent"},
		{"path in order by before limit", pg, `SELECT a FROM t ORDER BY data #>> '{x}' LIMIT 1`, "operator #>> has no equivalent"},
		{"path in subquery", pg, `SELECT * FROM (SELECT data #> '{a}' AS x FROM t) q WHERE EXISTS (SELECT 1)`, "operator #> has no equivalent"},
		{"dot in table name", pg, `SELECT a FROM "my.table"`, `quoted name "my.table"`},
		{"dot in mysql table name", my, "SELECT x FROM `db.t`", `quoted name "db.t"`},
		{"dot in alias after a string", pg, "SELECT 'it''s `ok`' AS \"a.b\" FROM t", `quoted name "a.b"`},
		{"backtick in name", my, "SELECT `a``b` FROM t", "quoted name \"a`b\""},
		{"backslash in name", pg, `SELECT "a\b" FROM t`, `quoted name "a\\b"`},
		{"tab in name", pg, "SELECT \"a\tb\" FROM t", `quoted name "a\tb"`},
		{"empty name", pg, `SELECT "" FROM t`, `quoted name ""`},
		{"dot in column", pg, `SELECT q."a.b" FROM q`, "a dot inside backticks may separate"},
		{"dot in cte", pg, `WITH "c.d" AS (SELECT 1 AS n) SELECT n FROM "c.d"`, `quoted name "c.d"`},
		{"dot in struct field", pg, `SELECT (s)."a.b" FROM t`, `quoted name "a.b"`},
		{"dot in one part of a path", ms, "SELECT x FROM [s].[t.u]", `quoted name "t.u"`},
		// Could be meant as a BigQuery path, but the source says one name.
		{"whole path from generic", keywords.DialectGeneric, "SELECT n FROM `p.d.t`", `quoted name "p.d.t"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tt.in, tt.from, keywords.DialectBigQuery)
			if err == nil {
				t.Fatalf("want an error, got %s", out)
			}
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) || uc.Target != keywords.DialectBigQuery {
				t.Errorf("want *UnsupportedConstructError for bigquery, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// TestTranspile_BigQueryNameRulesStayLocal checks that other targets keep
// their delimiters and operators, and that a BigQuery source is unaffected.
func TestTranspile_BigQueryNameRulesStayLocal(t *testing.T) {
	const pg, bq = keywords.DialectPostgreSQL, keywords.DialectBigQuery
	tests := []struct {
		from, to keywords.SQLDialect
		in, want string
	}{
		{pg, keywords.DialectRedshift, `SELECT "a.b", "userId" FROM t`, `SELECT "a.b", "userId" FROM t`},
		{pg, keywords.DialectMySQL, `SELECT "a.b" FROM t`, "SELECT `a.b` FROM t"},
		{pg, keywords.DialectGeneric, `SELECT data #> '{a}' FROM t`, `SELECT data #> '{a}' FROM t`},
		{pg, pg, `SELECT data #>> '{a}', "a.b" FROM t`, `SELECT data #>> '{a}', "a.b" FROM t`},
		{bq, bq, "SELECT `a b`, \"x\" FROM `p.d.t` # c", "SELECT `a b`, 'x' FROM `p.d.t` # c"},
	}
	for _, tt := range tests {
		got, err := transpiler.Transpile(tt.in, tt.from, tt.to)
		if err != nil || got != tt.want {
			t.Errorf("%s to %s: got %q, %v; want %q", tt.from, tt.to, got, err, tt.want)
		}
	}
}
