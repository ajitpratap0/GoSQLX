// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Date operands the tree proves through CASE arms, ClickHouse today() and a
// lambda body, and operands it leaves alone (#1050).
func TestTranspileDateArithmeticOperands(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "clickhouse today() to sqlserver", from: dClickHouse, to: dSQLServer,
			sql:  "SELECT today() + 1, today() - today()",
			want: "SELECT DATEADD(day, 1, CAST(GETDATE() AS DATE)), DATEDIFF(day, CAST(GETDATE() AS DATE), CAST(GETDATE() AS DATE))"},
		{name: "whole-number operands to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT CURRENT_DATE + -1, CURRENT_DATE + CAST('3' AS BIGINT), CURRENT_DATE + 2 * 3 % 2",
			want: "SELECT DATEADD(day, -1, CAST(GETDATE() AS DATE)), DATEADD(day, CAST('3' AS BIGINT), CAST(GETDATE() AS DATE)), DATEADD(day, 2 * 3 % 2, CAST(GETDATE() AS DATE))"},
		{name: "CASE of timestamps to mysql refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CASE WHEN a THEN CURRENT_TIMESTAMP END + 1 FROM t", refusal: "with a date or time operand"},
		{name: "CASE ELSE date to mysql refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CASE WHEN a THEN 1 ELSE CURRENT_DATE END - 1 FROM t", refusal: "with a date or time operand"},
		{name: "CASE of numbers unchanged", from: dPostgres, to: dMySQL,
			sql: "SELECT CASE WHEN a THEN 1 ELSE 2 END + 1 FROM t", want: "SELECT CASE WHEN a THEN 1 ELSE 2 END + 1 FROM t"},
		{name: "TIMESTAMP cast to mysql refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(x AS TIMESTAMP) + 1 FROM t", refusal: "with a date or time operand"},
		{name: "INTERVAL operand spelled for the target", from: dPostgres, to: dMySQL,
			sql: "SELECT CURRENT_DATE + INTERVAL '1 day'", want: "SELECT DATE_ADD(CURRENT_DATE, INTERVAL 1 DAY)"},
		{name: "date plus time literal", from: dPostgres, to: dSQLServer,
			sql: "SELECT DATE '2026-01-01' + TIME '10:00'", want: "SELECT CAST('2026-01-01' AS DATE) + CAST('10:00' AS TIME)"},
		{name: "mysql family current date", from: dMySQL, to: dMariaDB,
			sql: "SELECT CURDATE() + 1", want: "SELECT CURRENT_DATE + 1"},
	})
}

// CAST target types per source dialect for MySQL and MariaDB (#1050).
func TestTranspileMySQLCastTypeNames(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "character types", from: dPostgres, to: dMySQL,
			sql:  "SELECT CAST(x AS VARCHAR), CAST(x AS VARCHAR(10)), CAST(x AS CHARACTER VARYING), CAST(x AS TEXT) FROM t",
			want: "SELECT CAST(x AS CHAR), CAST(x AS CHAR(10)), CAST(x AS CHAR), CAST(x AS CHAR) FROM t"},
		{name: "floating types from postgres", from: dPostgres, to: dMySQL,
			sql:  "SELECT CAST(x AS JSON), CAST(x AS REAL), CAST(x AS FLOAT), CAST(x AS FLOAT4), CAST(x AS DOUBLE PRECISION) FROM t",
			want: "SELECT CAST(x AS JSON), CAST(x AS FLOAT), CAST(x AS DOUBLE), CAST(x AS FLOAT), CAST(x AS DOUBLE) FROM t"},
		{name: "oracle sized types", from: dOracle, to: dMySQL,
			sql:  "SELECT CAST(x AS NUMBER(10,2)), CAST(x AS VARCHAR2(20)), CAST(x AS CLOB) FROM t",
			want: "SELECT CAST(x AS DECIMAL(10,2)), CAST(x AS CHAR(20)), CAST(x AS CHAR) FROM t"},
		{name: "timestamps", from: dPostgres, to: dMySQL,
			sql:  "SELECT CAST(x AS TIMESTAMP), CAST(x AS TIMESTAMP(3)) FROM t",
			want: "SELECT CAST(x AS DATETIME(6)), CAST(x AS DATETIME(3)) FROM t"},
		{name: "sqlserver types", from: dSQLServer, to: dMySQL,
			sql:  "SELECT CAST(x AS NVARCHAR(MAX)), CAST(x AS DECIMAL), CAST(3.7 AS INT), CAST(x AS BIGINT UNSIGNED) FROM t",
			want: "SELECT CAST(x AS CHAR), CAST(x AS DECIMAL(18,0)), CAST(TRUNCATE(3.7, 0) AS SIGNED), CAST(TRUNCATE(x, 0) AS UNSIGNED) FROM t"},
		{name: "clickhouse integer casts", from: dClickHouse, to: dMySQL,
			sql:  "SELECT CAST(3.7 AS Int32), CAST('42' AS INT), CAST('-' AS INT), CAST('4a' AS INT) FROM t",
			want: "SELECT CAST(TRUNCATE(3.7, 0) AS SIGNED), CAST('42' AS SIGNED), CAST(TRUNCATE('-', 0) AS SIGNED), CAST(TRUNCATE('4a', 0) AS SIGNED) FROM t"},
		{name: "snowflake defaults", from: dSnowflake, to: dMySQL,
			sql: "SELECT CAST(x AS NUMBER), CAST(x AS STRING) FROM t", want: "SELECT CAST(x AS DECIMAL(38,0)), CAST(x AS CHAR) FROM t"},
		{name: "bigquery defaults", from: dBigQuery, to: dMySQL,
			sql:  "SELECT CAST(x AS NUMERIC), CAST(x AS FLOAT64), CAST(x AS INT64) FROM t",
			want: "SELECT CAST(x AS DECIMAL(38,9)), CAST(x AS DOUBLE), CAST(x AS SIGNED) FROM t"},
		{name: "redshift defaults", from: dRedshift, to: dMySQL,
			sql: "SELECT CAST(x AS DECIMAL), CAST(x AS REAL) FROM t", want: "SELECT CAST(x AS DECIMAL(18,0)), CAST(x AS FLOAT) FROM t"},
		{name: "mariadb JSON refused", from: dPostgres, to: dMariaDB,
			sql: "SELECT CAST(x AS JSON) FROM t", refusal: "MariaDB has no JSON cast"},
		{name: "oracle NUMBER without precision refused", from: dOracle, to: dMySQL,
			sql: "SELECT CAST(x AS NUMBER) FROM t", refusal: "oracle NUMBER without a precision"},
		{name: "postgres NUMERIC without precision refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(x AS NUMERIC) FROM t", refusal: "postgresql NUMERIC without a precision"},
		{name: "sqlite NUMERIC refused", from: dSQLite, to: dMySQL,
			sql: "SELECT CAST(x AS NUMERIC) FROM t", refusal: "sqlite NUMERIC keeps every digit"},
		{name: "time zone type refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(x AS TIMESTAMPTZ) FROM t", refusal: "no time-zone-aware type"},
		{name: "boolean refused", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(x AS BOOLEAN) FROM t", refusal: "no boolean cast"},
		{name: "sqlserver TIMESTAMP refused", from: dSQLServer, to: dMySQL,
			sql: "SELECT CAST(x AS TIMESTAMP) FROM t", refusal: "row version"},
	})
}

// Integer division and the ClickHouse NULL defaults on inputs they leave
// unchanged or rewrite only in part (#1050).
func TestTranspileDivisionAndClickHouseEdges(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "DIV to postgres", from: dMySQL, to: dPostgres,
			sql: "SELECT 7 DIV 0, a DIV b FROM t", want: "SELECT DIV(7, 0), DIV(a, b) FROM t"},
		{name: "DIV to sqlserver", from: dMySQL, to: dSQLServer,
			sql: "SELECT 7 DIV 2, 7.5 DIV 2, a DIV b FROM t", want: "SELECT 7 / 2, CAST(7.5 / 2 AS BIGINT), CAST(a / b AS BIGINT) FROM t"},
		{name: "slash between truncating dialects", from: dSQLServer, to: dPostgres,
			sql: "SELECT 7 / 2, CAST(a AS INT) / 2, 7 / 2.0, -7 / 2 FROM t", want: "SELECT 7 / 2, CAST(a AS INT) / 2, 7 / 2.0, -7 / 2 FROM t"},
		{name: "slash to mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT 7 / 2, a / b, 7 % 2 FROM t", want: "SELECT 7 DIV 2, a / b, 7 % 2 FROM t"},
		{name: "other window calls unchanged", from: dPostgres, to: dClickHouse,
			sql:  "SELECT SUM(v) OVER (ORDER BY id), LAG(v, 1, 0) OVER (ORDER BY id) FROM t",
			want: "SELECT SUM(v) OVER (ORDER BY id), LAG(v, 1, 0) OVER (ORDER BY id) FROM t"},
		{name: "CREATE TABLE AS has no place for the setting", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE r AS SELECT g, SUM(v) FROM t GROUP BY ROLLUP (g)", want: "CREATE TABLE r AS SELECT g, SUM(v) FROM t GROUP BY ROLLUP(g)"},
		{name: "parenthesized last operand has no place for the setting", from: dPostgres, to: dClickHouse,
			sql: "SELECT g FROM t GROUP BY ROLLUP (g) UNION ALL (SELECT 1)", want: "SELECT g FROM t GROUP BY ROLLUP(g) UNION ALL (SELECT 1)"},
		{name: "ordered set operation wrapped then given the setting", from: dPostgres, to: dClickHouse,
			sql:  "SELECT g FROM t GROUP BY ROLLUP (g) UNION ALL SELECT 1 ORDER BY 1",
			want: "SELECT * FROM (SELECT g FROM t GROUP BY ROLLUP(g) UNION ALL SELECT 1) ordered ORDER BY g SETTINGS group_by_use_nulls = 1"},
		{name: "lambda refused before date arithmetic", from: dClickHouse, to: dMySQL,
			sql: "SELECT arrayMap(x -> x + 1, [1, 2]), today() + 1", refusal: "lambda"},
	})
}

// OracleToday recognises TRUNC(CURRENT_DATE) with no unit or a day unit, and
// returns no replacement where the target has no session-time-zone date.
func TestOracleToday(t *testing.T) {
	cases := []struct {
		name, expr string
		to         keywords.SQLDialect
		ok         bool
		repl       string // "" for no replacement
	}{
		{"postgres", "TRUNC(CURRENT_DATE)", dPostgres, true, "CURRENT_DATE"},
		{"mysql day unit", "TRUNC(CURRENT_DATE, 'DD')", dMySQL, true, "CURDATE()"},
		{"sqlserver has none", "TRUNC(CURRENT_DATE)", dSQLServer, true, ""},
		{"month unit", "TRUNC(CURRENT_DATE, 'MM')", dPostgres, false, ""},
		{"numeric unit", "TRUNC(CURRENT_DATE, 1)", dPostgres, false, ""},
		{"three arguments", "TRUNC(CURRENT_DATE, 'DD', 1)", dPostgres, false, ""},
		{"quoted name", `TRUNC("CURRENT_DATE")`, dPostgres, false, ""},
		{"other call", "ROUND(CURRENT_DATE)", dPostgres, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect("SELECT "+tc.expr+" FROM dual", dOracle)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.expr, err)
			}
			defer ast.ReleaseAST(tree)
			sel, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok || len(sel.Columns) != 1 {
				t.Fatalf("expected a one-column SELECT, got %T", tree.Statements[0])
			}
			repl, got := rules.OracleToday(sel.Columns[0], tc.to)
			if got != tc.ok {
				t.Fatalf("OracleToday(%s, %s) ok = %v, want %v", tc.expr, tc.to, got, tc.ok)
			}
			text := ""
			if s, isSQL := repl.(interface{ SQL() string }); isSQL && repl != nil {
				text = s.SQL()
			}
			if text != tc.repl {
				t.Fatalf("OracleToday(%s, %s) = %q, want %q", tc.expr, tc.to, text, tc.repl)
			}
		})
	}
}
