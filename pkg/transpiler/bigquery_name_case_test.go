// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// BigQuery's lexical rules make column names and aliases case-insensitive, so
// two source names that differ only in case become one. Source: the BigQuery
// "Lexical structure and syntax" page; no engine was run.
func TestTranspileBigQueryNameCaseRefused(t *testing.T) {
	tests := []struct {
		name, sql string
		from      keywords.SQLDialect
		construct string
		pos       models.Location
	}{
		{"alias and sort column", `SELECT -x AS "X" FROM t ORDER BY x`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 34}},
		{"alias and column in a sort expression", `SELECT -x AS "X" FROM t ORDER BY x + 1`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 34}},
		{"alias and group column", `SELECT -x AS "X" FROM t GROUP BY x`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 34}},
		{"alias and having column", `SELECT -x AS "X" FROM t GROUP BY y HAVING max(x) > 1`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 47}},
		{"alias of another column", `SELECT y AS "X" FROM t ORDER BY x`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 33}},
		{"nested query", `UPDATE t SET a = 1 WHERE b IN (SELECT -x AS "X" FROM u ORDER BY x LIMIT 1)`, dPostgres, "(X and x)", models.Location{Line: 1, Column: 65}},
		{"output columns", `SELECT "Id", id FROM t`, dPostgres, "(Id and id)", models.Location{Line: 1, Column: 14}},
		{"output aliases", `SELECT a AS x, b AS "X" FROM t`, dPostgres, "(x and X)", models.Location{Line: 1, Column: 16}},
		{"columns of one table", `SELECT 1 FROM t WHERE t."Id" = t.id`, dPostgres, "(Id and id)", models.Location{Line: 1, Column: 32}},
		{"columns in a join", `SELECT 1 FROM t JOIN u ON "Id" = id`, dPostgres, "(Id and id)", models.Location{Line: 1, Column: 34}},
		{"table aliases across scopes", `SELECT a.k, (SELECT max(v) FROM s "A" WHERE "A".k = a.k) AS m FROM t a`, dPostgres, "(a and A)", models.Location{Line: 1, Column: 14}},
		{"joined table aliases", `SELECT 1 FROM t a JOIN u "A" ON a.k = "A".k`, dPostgres, "(a and A)", models.Location{Line: 1, Column: 1}},
		{"table names", `SELECT 1 FROM "Users" WHERE EXISTS (SELECT 1 FROM users WHERE users.id = "Users".id)`, dPostgres, "(Users and users)", models.Location{Line: 1, Column: 37}},
		{"cte names", `WITH "Q" AS (SELECT 1 AS v), q AS (SELECT 2 AS v) SELECT v FROM q`, dPostgres, "Q", models.Location{}},
		{"cte and aliased table", `WITH q AS (SELECT 1 AS v) SELECT v FROM "Q" z`, dPostgres, "(q and Q)", models.Location{}},
		{"snowflake quoted lower case", `SELECT "id", id FROM t`, dSnowflake, "(quoted id and unquoted id)", models.Location{Line: 1, Column: 14}},
		{"oracle", `SELECT -x AS "x" FROM t ORDER BY x`, dOracle, "(quoted x and unquoted x)", models.Location{Line: 1, Column: 34}},
		{"clickhouse without quotes", `SELECT Id, id FROM t`, dClickHouse, "(Id and id)", models.Location{Line: 1, Column: 12}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tt.sql, tt.from, keywords.DialectBigQuery)
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("Transpile = %q, %v; want an UnsupportedConstructError", out, err)
			}
			if !containsAll(uc.Construct, "names that differ only in letter case", tt.construct) {
				t.Errorf("Construct = %q, want it to name %q", uc.Construct, tt.construct)
			}
			if tt.pos.Line != 0 && uc.Pos != tt.pos {
				t.Errorf("Pos = %v, want %v", uc.Pos, tt.pos)
			}
		})
	}
}

// Names BigQuery reads as the source does stay.
func TestTranspileBigQueryNameCaseKept(t *testing.T) {
	const bq = keywords.DialectBigQuery
	runGapCases(t, []gapCase{
		{name: "alias named exactly", from: dPostgres, to: bq, sql: `SELECT -x AS "X" FROM t ORDER BY "X"`, want: "SELECT -x AS `X` FROM t ORDER BY `X` NULLS LAST"},
		{name: "alias of the same column", from: dPostgres, to: bq, sql: `SELECT id AS "ID", n FROM t WHERE id > 1 GROUP BY id, n`, want: "SELECT id AS `ID`, n FROM t WHERE id > 1 GROUP BY id, n"},
		{name: "unquoted names", from: dPostgres, to: bq, sql: `SELECT Foo AS "a b" FROM T WHERE foo = t.FOO`, want: "SELECT Foo AS `a b` FROM T WHERE foo = t.FOO"},
		{name: "quoted name in the folded case", from: dPostgres, to: bq, sql: `SELECT "id" AS a FROM t WHERE ID = 1`, want: "SELECT id AS a FROM t WHERE ID = 1"},
		{name: "snowflake quoted upper case", from: dSnowflake, to: bq, sql: `SELECT "ID" AS a FROM t WHERE id = 1`, want: "SELECT ID AS a FROM t WHERE id = 1"},
		{name: "columns of two tables", from: dPostgres, to: bq, sql: `SELECT t."Id" FROM t JOIN u ON t."Id" = u.id`, want: "SELECT t.`Id` FROM t INNER JOIN u ON t.`Id` = u.id"},
		{name: "separate scopes", from: dPostgres, to: bq, sql: `SELECT "Id" FROM t UNION ALL SELECT id FROM u`, want: "SELECT `Id` FROM t UNION ALL SELECT id FROM u"},
		{name: "column and table", from: dPostgres, to: bq, sql: `SELECT "Users" FROM users`, want: "SELECT `Users` FROM users"},
		{name: "mysql columns ignore case", from: dMySQL, to: bq, sql: "SELECT a AS `X` FROM t WHERE x = 1", want: "SELECT a AS X FROM t WHERE x = 1"},
	})
}

// Only BigQuery reads the names as one.
func TestTranspileNameCaseOtherTargets(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "snowflake", from: dPostgres, to: dSnowflake, sql: `SELECT -x AS "X" FROM t ORDER BY x`, want: `SELECT -x AS "X" FROM t ORDER BY x`},
	})
}

// SYSDATE() is the session time in MySQL and MariaDB and UTC in Snowflake.
func TestTranspileSysdateCall(t *testing.T) {
	refused := []struct {
		from, to keywords.SQLDialect
		sql      string
		hint     string
	}{
		{dMySQL, dSnowflake, "SELECT SYSDATE()", "session time zone"},
		{dMariaDB, dSnowflake, "SELECT a FROM t WHERE b < sysdate(6)", "session time zone"},
		{dMySQL, dPostgres, "SELECT SYSDATE()", "session time zone"},
		{dSnowflake, dMySQL, "SELECT SYSDATE()", "UTC"},
		{dSnowflake, dMariaDB, "INSERT INTO t (a) VALUES (SYSDATE())", "UTC"},
	}
	for _, tt := range refused {
		out, err := transpiler.Transpile(tt.sql, tt.from, tt.to)
		var uc *transpiler.UnsupportedConstructError
		if !errors.As(err, &uc) {
			t.Errorf("%s to %s: %s = %q, %v; want an UnsupportedConstructError", tt.from, tt.to, tt.sql, out, err)
			continue
		}
		if !containsAll(uc.Construct, "SYSDATE()") || !containsAll(uc.Hint, tt.hint) {
			t.Errorf("%s to %s: got %q with hint %q, want a hint about %q", tt.from, tt.to, uc.Construct, uc.Hint, tt.hint)
		}
	}
	runGapCases(t, []gapCase{
		{name: "mysql to mariadb", from: dMySQL, to: dMariaDB, sql: "SELECT SYSDATE(6)", want: "SELECT SYSDATE(6)"},
		{name: "snowflake to snowflake", from: dSnowflake, to: dSnowflake, sql: "SELECT SYSDATE()", want: "SELECT SYSDATE()"},
		{name: "oracle sysdate", from: dOracle, to: dSnowflake, sql: "SELECT SYSDATE FROM t", want: "SELECT CURRENT_TIMESTAMP FROM t"},
	})
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
