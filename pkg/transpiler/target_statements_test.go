// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The forms below were run on MySQL 8.4, MariaDB 11.8, PostgreSQL 17,
// ClickHouse 26, SQL Server 2019 and 2022, and Oracle Free (#1149).

func TestTranspileTargetCalls(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "COUNT_BIG", from: tgMs, to: tgMy, sql: "SELECT COUNT_BIG(*) FROM t", want: "SELECT COUNT(*) FROM t"},
		{name: "GROUPING", from: tgPg, to: tgMs, sql: "SELECT GROUPING(a, b) FROM t GROUP BY CUBE(a, b)",
			want: "SELECT GROUPING_ID(a, b) FROM t GROUP BY CUBE(a, b)"},
		{name: "ROUND", from: tgOr, to: tgMs, sql: "SELECT ROUND(a) FROM t", want: "SELECT ROUND(a, 0) FROM t"},
		{name: "bool_and", from: tgPg, to: tgMy, sql: "SELECT bool_and(a), bool_or(a), every(a) FROM t",
			want: "SELECT MIN(a), MAX(a), MIN(a) FROM t"},
		{name: "SQLite max", from: tgSl, to: tgMy, sql: "SELECT max(a, b), min(a, b), max(a) FROM t",
			want: "SELECT GREATEST(a, b), LEAST(a, b), max(a) FROM t"},
		{name: "SQLite now", from: tgSl, to: tgMa, sql: "SELECT date('now'), datetime('now')",
			want: "SELECT CAST(UTC_TIMESTAMP(3) AS DATE), UTC_TIMESTAMP(3)"},
		{name: "DATE", from: tgMy, to: tgMs, sql: "SELECT DATE(a) FROM t", want: "SELECT CAST(a AS DATE) FROM t"},
		{name: "DATEDIFF", from: tgMy, to: tgMs, sql: "SELECT DATEDIFF(b, a) FROM t", want: "SELECT DATEDIFF(day, a, b) FROM t"},
		{name: "dateDiff", from: tgCh, to: tgMs, sql: "SELECT dateDiff('hour', a, b) FROM t", want: "SELECT dateDiff(hour, a, b) FROM t"},
		{name: "SUBSTR", from: tgOr, to: tgMs, sql: "SELECT SUBSTR(a, 2, 3) FROM t", want: "SELECT SUBSTRING(a, 2, 3) FROM t"},
		{name: "SUBSTR from the end", from: tgOr, to: tgMs, sql: "SELECT SUBSTR(a, -2, 1) FROM t", refusal: "SUBSTR with start -2"},
		{name: "POSITION SQL Server", from: tgMy, to: tgMs, sql: "SELECT POSITION('a' IN s) FROM t", want: "SELECT CHARINDEX('a', s) FROM t"},
		{name: "POSITION Oracle", from: tgMy, to: tgOr, sql: "SELECT POSITION('a' IN s) FROM t", want: "SELECT INSTR(s, 'a') FROM t"},
		{name: "TRIM side", from: tgPg, to: tgMs, sql: "SELECT TRIM(LEADING FROM s), TRIM(TRAILING FROM s) FROM t",
			want: "SELECT LTRIM(s), RTRIM(s) FROM t"},
		{name: "TRIM ClickHouse", from: tgPg, to: tgCh, sql: "SELECT TRIM(LEADING FROM s) FROM t", want: "SELECT TRIM(LEADING ' ' FROM s) FROM t"},
		{name: "sequence", from: tgPg, to: tgMa, sql: "SELECT nextval('q'), currval('q'), setval('q', 5)",
			want: "SELECT nextval(q), LASTVAL(q), setval(q, 5)"},
		{name: "OVERLAY ClickHouse", from: tgPg, to: tgCh, sql: "SELECT OVERLAY(s PLACING 'x' FROM 2 FOR 1) FROM t",
			want: "SELECT OVERLAY(s PLACING 'x' FROM 2 FOR 1) FROM t"},
	})
	refuse := func(from, to keywords.SQLDialect, sql, construct string) gapCase {
		return gapCase{name: construct + " " + string(from) + " " + string(to), from: from, to: to, sql: sql, refusal: construct}
	}
	runGapCases(t, []gapCase{
		refuse(tgPg, tgMs, "SELECT TRIM(LEADING '0' FROM s) FROM t", "TRIM(LEADING characters FROM s)"),
		refuse(tgPg, tgMs, "SELECT POSITION(a IN s) FROM t", "POSITION(x IN s)"),
		refuse(tgPg, tgOr, "SELECT bool_and(a) FROM t", "bool_and()"),
		{name: "SQLite MAX with NULL", from: tgSl, to: tgPg, sql: "SELECT max(a, b) FROM t", want: "SELECT CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE GREATEST(a, b) END FROM t"},
		{name: "SQLite UTC", from: tgSl, to: tgPg, sql: "SELECT datetime('now')", want: "SELECT CURRENT_TIMESTAMP AT TIME ZONE 'UTC'"},
		{name: "strftime", from: tgSl, to: tgMy, sql: "SELECT strftime('%Y', a) FROM t", want: "SELECT DATE_FORMAT(a, '%Y') FROM t"},
		refuse(tgSl, tgPg, "SELECT random()", "random()"),
		refuse(tgCh, tgPg, "SELECT arrayJoin(a) FROM t", "arrayJoin()"),
		refuse(tgCh, tgMy, "SELECT sumIfState(a, a > 0) FROM t", "sumIfState()"),
		refuse(tgCh, tgMs, "SELECT dateDiff('week', a, b) FROM t", "dateDiff('week', ...)"),
		refuse(tgSf, tgMy, "SELECT CURRENT_WAREHOUSE()", "CURRENT_WAREHOUSE()"),
		refuse(tgMs, tgPg, "SELECT a FROM t WHERE CONTAINS(a, 'x')", "CONTAINS()"),
		refuse(tgPg, tgMy, "SELECT nextval('q')", "nextval()"),
		refuse(tgMy, tgPg, "SELECT AES_ENCRYPT(a, 'k') FROM t", "AES_ENCRYPT()"),
		refuse(tgMy, tgOr, "SELECT JSON_OBJECT('a', a) FROM t", "JSON_OBJECT(key, value)"),
		refuse(tgMy, tgOr, "SELECT UUID()", "UUID()"),
		refuse(tgOr, tgMs, "SELECT TRUNC(d, 'MM') FROM t", "TRUNC(date, format)"),
		{name: "SYSTIMESTAMP", from: tgOr, to: tgPg, sql: "SELECT SYSTIMESTAMP FROM DUAL", want: "SELECT CURRENT_TIMESTAMP"},
		refuse(tgPg, tgMs, "SELECT LOCALTIME", "LOCALTIME"),
		refuse(tgPg, tgMy, "SELECT EXTRACT(EPOCH FROM a) FROM t", "EXTRACT(EPOCH)"),
		refuse(tgPg, tgMy, "SELECT a -> 'k' FROM t", "JSON operator ->"),
		refuse(tgPg, tgMy, "SELECT INTERVAL '1 day'", "INTERVAL as a value"),
	})
}

func TestTranspileTargetTypes(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "Oracle to PostgreSQL", from: tgOr, to: tgPg, sql: "CREATE TABLE t (a NUMBER(10), b VARCHAR2(5), c CLOB, d BLOB, e BINARY_DOUBLE)",
			want: "CREATE TABLE t (a NUMERIC(10), b VARCHAR(5), c TEXT, d BYTEA, e DOUBLE PRECISION)"},
		{name: "Oracle to MySQL", from: tgOr, to: tgMy, sql: "CREATE TABLE t (a NUMBER(10, 2), b VARCHAR2(5 CHAR), c CLOB, d RAW(16))",
			want: "CREATE TABLE t (a DECIMAL(10, 2), b VARCHAR(5), c LONGTEXT, d VARBINARY(16))"},
		{name: "Oracle to SQL Server", from: tgOr, to: tgMs, sql: "CREATE TABLE t (a NUMBER(10), b VARCHAR2(5), c CLOB, d BLOB)",
			want: "CREATE TABLE t (a DECIMAL(10), b NVARCHAR(5), c NVARCHAR(MAX), d VARBINARY(MAX))"},
		{name: "VARCHAR without a length", from: tgSf, to: tgMs, sql: "SELECT CAST(a AS VARCHAR) FROM t", want: "SELECT CAST(a AS NVARCHAR(MAX)) FROM t"},
		{name: "DATETIME", from: tgMy, to: tgPg, sql: "ALTER TABLE t ADD COLUMN a DATETIME", want: "ALTER TABLE t ADD COLUMN a TIMESTAMP(0)"},
		{name: "TIMESTAMPTZ", from: tgPg, to: tgOr, sql: "ALTER TABLE t ADD COLUMN a TIMESTAMPTZ",
			want: "ALTER TABLE t ADD a TIMESTAMP(6) WITH LOCAL TIME ZONE"},
		{name: "JSONB", from: tgPg, to: tgMy, sql: "SELECT CAST('1' AS jsonb)", want: "SELECT CAST('1' AS JSON)"},
		{name: "user type", from: tgPg, to: tgMs, sql: "CREATE TABLE t (a mood)", want: "CREATE TABLE t (a mood)"},
		{name: "TEXT Oracle", from: tgPg, to: tgOr, sql: "SELECT CAST(a AS TEXT) FROM t", refusal: "type TEXT"},
		{name: "ENUM PostgreSQL", from: tgMy, to: tgPg, sql: "CREATE TABLE t (a ENUM('x', 'y'))", refusal: "type ENUM"},
		{name: "VARIANT", from: tgSf, to: tgPg, sql: "SELECT CAST(a AS VARIANT) FROM t", refusal: "type VARIANT"},
		{name: "BLOB PostgreSQL", from: tgSl, to: tgPg, sql: "SELECT CAST(a AS BLOB) FROM t", refusal: "type BLOB"},
		{name: "UInt128", from: tgCh, to: tgPg, sql: "SELECT CAST(a AS UInt128) FROM t", refusal: "type UInt128"},
		{name: "MySQL cast", from: tgPg, to: tgMy, sql: "SELECT CAST(a AS mood) FROM t", refusal: "type mood"},
		{name: "wide NUMBER", from: tgOr, to: tgMy, sql: "CREATE TABLE t (a NUMBER(38, 34))", refusal: "type NUMBER"},
	})
}

func TestTranspileTargetStatements(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "UPDATE FROM MySQL", from: tgPg, to: tgMy, sql: "UPDATE t SET v = u.v FROM u WHERE t.id = u.id",
			want: "UPDATE t INNER JOIN u ON t.id = u.id SET t.v = u.v"},
		{name: "UPDATE FROM alias MySQL", from: tgPg, to: tgMa, sql: "UPDATE t x SET v = y.v FROM u y WHERE x.id = y.id",
			want: "UPDATE t x INNER JOIN u y ON x.id = y.id SET x.v = y.v"},
		{name: "UPDATE FROM alias SQL Server", from: tgPg, to: tgMs, sql: "UPDATE t x SET v = y.v FROM u y WHERE x.id = y.id",
			want: "UPDATE x SET v = y.v FROM t x INNER JOIN u y ON x.id = y.id"},
		{name: "UPDATE FROM ClickHouse", from: tgPg, to: tgCh, sql: "UPDATE t SET v = u.v FROM u WHERE t.id = u.id", refusal: "UPDATE ... FROM"},
		{name: "row alias", from: tgMy, to: tgMa, sql: "INSERT INTO t (a, b) VALUES (1, 2) AS n ON DUPLICATE KEY UPDATE b = n.b + 1",
			want: "INSERT INTO t (a, b) VALUES (1, 2) ON DUPLICATE KEY UPDATE b = VALUES(b) + 1"},
		{name: "window order SQL Server", from: tgPg, to: tgMs, sql: "SELECT ROW_NUMBER() OVER (PARTITION BY a) FROM t",
			want: "SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY (SELECT NULL)) FROM t"},
		{name: "window order Oracle", from: tgPg, to: tgOr, sql: "SELECT ROW_NUMBER() OVER () FROM t",
			want: "SELECT ROW_NUMBER() OVER (ORDER BY NULL) FROM t"},
		{name: "star", from: tgPg, to: tgMy, sql: "SELECT a, * FROM t", want: "SELECT a, t.* FROM t"},
		{name: "star of a join", from: tgPg, to: tgMy, sql: "SELECT t.a, * FROM t JOIN u ON t.a = u.a", refusal: "* after another column"},
		{name: "joined table list", from: tgMy, to: tgOr, sql: "SELECT * FROM a LEFT JOIN (b, c) ON a.i = b.i",
			want: "SELECT * FROM a LEFT JOIN (b CROSS JOIN c) ON a.i = b.i"},
		{name: "two signs", from: tgPg, to: tgOr, sql: "SELECT - (-1)", want: "SELECT -(-1) FROM DUAL"},
		{name: "TABLE", from: tgMy, to: tgMa, sql: "TABLE t", want: "SELECT * FROM t"},
		{name: "LIKE INCLUDING ALL", from: tgPg, to: tgMy, sql: "CREATE TABLE a (LIKE b INCLUDING ALL)", want: "CREATE TABLE a (LIKE b)"},
		{name: "reserved CTE name", from: tgPg, to: tgMs, sql: "WITH top AS (SELECT 1 AS a) SELECT a FROM top",
			want: "WITH [top] AS (SELECT 1 AS a) SELECT a FROM [top]"},
		{name: "unnamed key", from: tgPg, to: tgCh, sql: "CREATE TABLE t (a INT, CONSTRAINT k PRIMARY KEY (a))",
			want: "CREATE TABLE t (a INT, PRIMARY KEY (a))"},
		{name: "UNIQUE ClickHouse", from: tgPg, to: tgCh, sql: "CREATE TABLE t (a INT, UNIQUE (a))", refusal: "UNIQUE constraint"},
		{name: "nested ORDER BY", from: tgPg, to: tgMs, sql: "SELECT * FROM (SELECT a FROM t ORDER BY a) x", refusal: "ORDER BY in a subquery"},
		{name: "nested ORDER BY with a limit", from: tgMy, to: tgMs, sql: "SELECT * FROM (SELECT a FROM t ORDER BY a LIMIT 3) x",
			want: "SELECT * FROM (SELECT TOP 3 a FROM t ORDER BY a) x"},
		{name: "nested WITH", from: tgPg, to: tgMs, sql: "SELECT * FROM (WITH c AS (SELECT 1 AS a) SELECT a FROM c) x", refusal: "WITH inside a subquery"},
		{name: "catalog table", from: tgSl, to: tgPg, sql: "SELECT name FROM sqlite_master", refusal: "catalog table sqlite_master"},
		{name: "SELECT INTO", from: tgMs, to: tgMa, sql: "SELECT a INTO b FROM t", want: "CREATE TABLE b AS SELECT a FROM t"},
		{name: "public schema", from: tgPg, to: tgOr, sql: "SELECT a FROM public.t", refusal: "schema public"},
		{name: "RESET", from: tgPg, to: tgMy, sql: "RESET ALL", refusal: "RESET"},
		{name: "try and catch", from: tgMs, to: tgPg, sql: "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH", refusal: "BEGIN TRY"},
	})
}

// A statement translated to its own dialect keeps every form.
func TestTranspileTargetFormsKeptAtHome(t *testing.T) {
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{tgSl, "SELECT max(a, b), datetime('now') FROM sqlite_master"},
		{tgOr, "SELECT SYSTIMESTAMP, CAST(a AS VARCHAR2(5)) FROM DUAL"},
		{tgPg, "UPDATE t SET v = u.v FROM u WHERE t.id = u.id"},
		{tgPg, "SELECT * FROM (SELECT a FROM t ORDER BY a) x"},
		{tgMy, "TABLE t"},
	} {
		runGapCases(t, []gapCase{{name: tc.sql, from: tc.d, to: tc.d, sql: tc.sql, want: tc.sql}})
	}
}
