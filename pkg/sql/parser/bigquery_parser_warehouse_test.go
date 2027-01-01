// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestBigQueryWarehouseSyntaxErrors(t *testing.T) {
	checkWarehouseSyntaxErrors(t, keywords.DialectBigQuery, []warehouseSyntaxCase{
		{"view column option value", "CREATE VIEW v (id OPTIONS(description = )) AS SELECT id FROM t", "unexpected token: RPAREN (')')", 1, 41},
		{"materialized view partition by", "CREATE MATERIALIZED VIEW mv PARTITION d AS SELECT d FROM t", "expected BY after PARTITION,", 1, 39},
		{"materialized view partition expression", "CREATE MATERIALIZED VIEW mv PARTITION BY AS SELECT d FROM t", "unexpected token: AS ('AS')", 1, 42},
		{"materialized view cluster by", "CREATE MATERIALIZED VIEW mv CLUSTER id AS SELECT id FROM t", "expected BY after CLUSTER,", 1, 37},
		{"drop all row access policies", "DROP ALL ROW POLICIES ON t", "expected ACCESS,", 1, 14},
		{"drop index if exists", "DROP SEARCH INDEX IF idx ON t", "expected EXISTS,", 1, 22},
		{"drop index name", "DROP SEARCH INDEX 123 ON t", "expected object name,", 1, 19},
		{"drop index table name", "DROP SEARCH INDEX idx ON 123", "expected table name after ON,", 1, 26},
		{"index column list", "CREATE SEARCH INDEX idx ON t OPTIONS(analyzer = 'LOG_ANALYZER')", "expected named index and column list,", 1, 30},
		{"index all columns", "CREATE SEARCH INDEX idx ON t(ALL FIELDS)", "expected COLUMNS after ALL,", 1, 34},
		{"index column expression", "CREATE SEARCH INDEX idx ON t(,)", "unexpected token: COMMA (',')", 1, 30},
		{"index columns closing parenthesis", "CREATE SEARCH INDEX idx ON t(ALL COLUMNS OPTIONS(analyzer = 'LOG_ANALYZER')", "expected ) after index columns,", 1, 42},
		{"vector index storing column", "CREATE VECTOR INDEX idx ON t(embedding) STORING (123) OPTIONS(index_type = 'IVF')", "expected column name,", 1, 50},
		{"default collation string", "ALTER TABLE t SET DEFAULT COLLATE 123", "expected collation string,", 1, 35},
		{"undrop schema keyword", "UNDROP `SCHEMA` ds", "expected SCHEMA,", 1, 8},
		{"undrop if not exists", "UNDROP SCHEMA IF EXISTS ds", "expected NOT EXISTS,", 1, 18},
		{"undrop schema name", "UNDROP SCHEMA 123", "expected schema name,", 1, 15},
		{"alter model if exists", "ALTER MODEL IF m SET OPTIONS(description = 'forecast')", "expected EXISTS,", 1, 16},
		{"export model name", "EXPORT MODEL 123 OPTIONS(uri = 'gs://bucket/model')", "expected model name,", 1, 14},
		{"alter model set", "ALTER MODEL m OPTIONS(description = 'forecast')", "expected SET,", 1, 15},
		{"model option equals", "ALTER MODEL m SET OPTIONS(description 'forecast')", "expected = after option name,", 1, 39},
		{"table function if not exists", "CREATE TABLE FUNCTION IF NOT f() AS (SELECT 1)", "expected NOT EXISTS,", 1, 30},
		{"table function name", "CREATE TABLE FUNCTION 123() AS (SELECT 1)", "expected table function name,", 1, 23},
		{"table function parameter list", "CREATE TABLE FUNCTION f AS (SELECT 1)", "expected parameter list,", 1, 25},
		{"table function parameter name", "CREATE TABLE FUNCTION f(123 INT64) AS (SELECT 1)", "expected name,", 1, 25},
		{"table function returns table type", "CREATE TABLE FUNCTION f() RETURNS INT64 AS (SELECT 1)", "expected TABLE<,", 1, 35},
		{"table function return column name", "CREATE TABLE FUNCTION f() RETURNS TABLE<123 INT64> AS (SELECT 1)", "expected name,", 1, 41},
		{"table function parameter type", "CREATE TABLE FUNCTION f(n) AS (SELECT 1)", "expected data type,", 1, 26},
		{"table function parameter separator", "CREATE TABLE FUNCTION f(n INT64 m INT64) AS (SELECT n)", "expected end of column list or comma,", 1, 33},
		{"table function option equals", "CREATE TABLE FUNCTION f() OPTIONS(description 'one') AS (SELECT 1)", "expected = after option name,", 1, 47},
		{"table function as keyword", "CREATE TABLE FUNCTION f() SELECT 1", "expected AS query,", 1, 27},
		{"table function query", "CREATE TABLE FUNCTION f() AS (123)", "expected SELECT or WITH,", 1, 31},
		{"table function query closing parenthesis", "CREATE TABLE FUNCTION f() AS (SELECT 1;", "expected ) after table function query,", 1, 39},
		{"week weekday closing parenthesis", "SELECT EXTRACT(WEEK(MONDAY FROM d)", "expected ) after weekday,", 1, 28},
		{"range closing angle bracket", "SELECT RANGE<DATE '[2020-01-01, 2020-12-31)'", "expected > and range string,", 1, 19},
		{"with expression binding name", "SELECT WITH(123 AS 1, 1)", "expected binding name,", 1, 13},
		{"with expression binding value", "SELECT WITH(n AS , n)", "unexpected token: COMMA (',')", 1, 18},
		{"with expression missing bindings", "SELECT WITH(1)", "expected name AS expression,", 1, 13},
		{"with expression result", "SELECT WITH(n AS 1, )", "unexpected token: RPAREN (')')", 1, 21},
		{"with expression closing parenthesis", "SELECT WITH(n AS 1, n;", "expected ) after WITH expression,", 1, 22},
		{"privacy modifier name", "SELECT WITH UNKNOWN_PRIVACY COUNT(*) FROM t", "expected DIFFERENTIAL_PRIVACY or AGGREGATION_THRESHOLD,", 1, 13},
		{"privacy options opening parenthesis", "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS epsilon = 1 COUNT(*) FROM t", "expected ( after OPTIONS,", 1, 42},
		{"privacy option equals", "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS(epsilon 1) COUNT(*) FROM t", "expected =,", 1, 50},
		{"privacy options closing parenthesis", "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS(epsilon = 1\n  COUNT(*) FROM t", "expected ) after privacy options,", 2, 3},
	})
}

func TestBigQueryWarehouseDropNames(t *testing.T) {
	t.Run("table named function", func(t *testing.T) {
		const sql = "DROP TABLE function"
		stmt := parseWarehouseStatement[*ast.DropStatement](t, keywords.DialectBigQuery, sql)
		if stmt.ObjectType != "TABLE" || len(stmt.Names) != 1 || stmt.Names[0] != "function" {
			t.Fatalf("expected a table named function, got %#v", stmt)
		}
	})
	t.Run("table function in domain-scoped project", func(t *testing.T) {
		const sql = "DROP TABLE FUNCTION `example.com:analytics`.sales.top_orders"
		stmt := parseWarehouseStatement[*ast.DropStatement](t, keywords.DialectBigQuery, sql)
		if stmt.ObjectType != "TABLE FUNCTION" || len(stmt.Names) != 1 || len(stmt.NameQuotes) != 1 {
			t.Fatalf("expected one qualified table function name, got %#v", stmt)
		}
		parts, count := stmt.NameDots(0).Parts(stmt.Names[0], stmt.NameQuotes[0])
		if count != 3 || parts != [3]string{"example.com:analytics", "sales", "top_orders"} {
			t.Fatalf("expected project, dataset and routine name, got %q", parts)
		}
	})
}
