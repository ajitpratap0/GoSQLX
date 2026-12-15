// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import "testing"

// Date plus or minus a whole number of days (#1050). PostgreSQL, Oracle,
// Snowflake, Redshift, BigQuery and ClickHouse add days; SQL Server rejects
// date + int, and MySQL, MariaDB and SQLite do numeric arithmetic on it
// (DATE '2026-12-31' + 1 is 20261232 in MySQL and 2027 in SQLite).
func TestTranspileDateIntegerArithmetic(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "sqlserver CURRENT_DATE + 1", from: dPostgres, to: dSQLServer,
			sql: "SELECT CURRENT_DATE + 1", want: "SELECT DATEADD(day, 1, CAST(GETDATE() AS DATE))"},
		{name: "sqlserver cast - 2", from: dPostgres, to: dSQLServer,
			sql: "SELECT CAST(x AS DATE) - 2 FROM t", want: "SELECT DATEADD(day, -2, CAST(x AS DATE)) FROM t"},
		{name: "sqlserver int + date literal", from: dPostgres, to: dSQLServer,
			sql: "SELECT 3 + DATE '2026-12-31'", want: "SELECT DATEADD(day, 3, CAST('2026-12-31' AS DATE))"},
		{name: "sqlserver integer expression", from: dPostgres, to: dSQLServer,
			sql: "SELECT CURRENT_DATE + (1 + CAST(n AS INT)) FROM t", want: "SELECT DATEADD(day, (1 + CAST(n AS INT)), CAST(GETDATE() AS DATE)) FROM t"},
		{name: "sqlserver date - date", from: dPostgres, to: dSQLServer,
			sql: "SELECT DATE '2027-01-01' - CAST(d AS DATE) FROM t", want: "SELECT DATEDIFF(day, CAST(d AS DATE), CAST('2027-01-01' AS DATE)) FROM t"},
		// An operand that is itself date ± n is a date.
		{name: "sqlserver nested date arithmetic", from: dPostgres, to: dSQLServer,
			sql:  "SELECT (CURRENT_DATE + 1) - CURRENT_DATE, (DATE '2026-01-01' + 1) + 2",
			want: "SELECT DATEDIFF(day, CAST(GETDATE() AS DATE), (DATEADD(day, 1, CAST(GETDATE() AS DATE)))), DATEADD(day, 2, (DATEADD(day, 1, CAST('2026-01-01' AS DATE))))"},
		{name: "mysql nested date arithmetic", from: dPostgres, to: dMySQL,
			sql:  "SELECT (CURRENT_DATE + 1) - CURRENT_DATE",
			want: "SELECT DATEDIFF((DATE_ADD(CURRENT_DATE, INTERVAL 1 DAY)), CURRENT_DATE)"},
		// SQLite reads CAST('2026-02-28' AS DATE) as the number 2026; its date
		// functions take the text.
		{name: "sqlite cast operand", from: dPostgres, to: dSQLite,
			sql:  "SELECT CAST('2026-02-28' AS DATE) + 1, CAST(x AS DATE) - DATE '2026-01-01' FROM t",
			want: "SELECT DATE('2026-02-28', '+1 days'), CAST(JULIANDAY(x) - JULIANDAY('2026-01-01') AS INTEGER) FROM t"},
		{name: "sqlite nested date arithmetic", from: dPostgres, to: dSQLite,
			sql:  "SELECT (DATE '2026-01-01' + 1) + 2",
			want: "SELECT DATE((DATE('2026-01-01', '+1 days')), '+2 days')"},
		{name: "sqlserver unknown operand", from: dPostgres, to: dSQLServer,
			sql: "SELECT CURRENT_DATE + n FROM t", refusal: "date arithmetic"},
		{name: "mysql + 1", from: dPostgres, to: dMySQL,
			sql: "SELECT CURRENT_DATE + 1", want: "SELECT DATE_ADD(CURRENT_DATE, INTERVAL 1 DAY)"},
		{name: "mariadb - 2", from: dOracle, to: dMariaDB,
			sql: "SELECT DATE '2026-12-31' - 2 FROM dual", want: "SELECT DATE_SUB(DATE '2026-12-31', INTERVAL 2 DAY) FROM dual"},
		{name: "mysql date - date", from: dPostgres, to: dMySQL,
			sql: "SELECT DATE '2027-01-01' - DATE '2026-12-01'", want: "SELECT DATEDIFF(DATE '2027-01-01', DATE '2026-12-01')"},
		{name: "mysql unknown operand", from: dPostgres, to: dMySQL,
			sql: "SELECT CURRENT_DATE - n FROM t", refusal: "date arithmetic"},
		{name: "sqlite + 1", from: dPostgres, to: dSQLite,
			sql: "SELECT DATE '2026-12-31' + 1", want: "SELECT DATE('2026-12-31', '+1 days')"},
		{name: "sqlite - expression", from: dPostgres, to: dSQLite,
			sql: "SELECT CURRENT_DATE - (1 + 2)", want: "SELECT DATE(CURRENT_DATE, (0 - ((1 + 2))) || ' days')"},
		{name: "sqlite date - date", from: dPostgres, to: dSQLite,
			sql: "SELECT DATE '2027-01-01' - DATE '2026-12-01'", want: "SELECT CAST(JULIANDAY('2027-01-01') - JULIANDAY('2026-12-01') AS INTEGER)"},
		{name: "oracle unchanged", from: dPostgres, to: dOracle,
			sql: "SELECT DATE '2026-12-31' + 1 FROM dual", want: "SELECT DATE '2026-12-31' + 1 FROM dual"},
		{name: "oracle CURRENT_DATE is a day", from: dPostgres, to: dOracle,
			sql: "SELECT CURRENT_DATE + 1", want: "SELECT TRUNC(CURRENT_DATE) + 1 FROM DUAL"},
		{name: "clickhouse unchanged", from: dPostgres, to: dClickHouse,
			sql: "SELECT DATE '2026-12-31' + 1", want: "SELECT DATE '2026-12-31' + 1"},
		{name: "snowflake unchanged", from: dPostgres, to: dSnowflake,
			sql: "SELECT CURRENT_DATE + 1", want: "SELECT CURRENT_DATE + 1"},
		{name: "numeric source refused", from: dMySQL, to: dPostgres,
			sql: "SELECT CURRENT_DATE + 1", refusal: "date arithmetic"},
		{name: "numeric source between mysql family", from: dMySQL, to: dMariaDB,
			sql: "SELECT CURRENT_DATE + 1", want: "SELECT CURRENT_DATE + 1"},
		// SQL Server rejects date + int, and its datetime + n adds days too:
		// a column copied there keeps its meaning or fails.
		{name: "unknown column operands unchanged for sqlserver", from: dPostgres, to: dSQLServer,
			sql: "SELECT d + 1 FROM t", want: "SELECT d + 1 FROM t"},
		// The tree has no schema: a column, parameter or call of unknown type
		// is copied as v1.18.2 did (a DATE column + 1 is a known gap, see
		// CLI_GUIDE). An operand the tree shows to be a date or time that
		// the rewrite cannot prove a DATE is refused for MySQL, MariaDB and
		// SQLite, which would read it as a number.
		{name: "column + 1 to mysql unchanged", from: dPostgres, to: dMySQL,
			sql: "SELECT d + 1 FROM t", want: "SELECT d + 1 FROM t"},
		{name: "everyday column arithmetic unchanged", from: dPostgres, to: dMySQL,
			sql:  "SELECT id + 1, MAX(a) - MIN(a), COALESCE(a, 0) + 1, ROUND(a) + 1 FROM t WHERE id - 1 > 0 LIMIT 10 OFFSET 2",
			want: "SELECT id + 1, MAX(a) - MIN(a), COALESCE(a, 0) + 1, ROUND(a) + 1 FROM t WHERE id - 1 > 0 LIMIT 10 OFFSET 2"},
		{name: "update counter unchanged", from: dPostgres, to: dMariaDB,
			sql: "UPDATE t SET n = n + 1", want: "UPDATE t SET n = n + 1"},
		{name: "1 + column to sqlite unchanged", from: dPostgres, to: dSQLite,
			sql: "SELECT 1 + d FROM t", want: "SELECT 1 + d FROM t"},
		{name: "oracle DATE cast + 1 to mysql", from: dOracle, to: dMySQL,
			sql: "SELECT CAST(x AS DATE) + 1 FROM t", refusal: "date or time operand"},
		{name: "timestamp cast + 1 to sqlite", from: dPostgres, to: dSQLite,
			sql: "SELECT CAST(x AS TIMESTAMP) - 1 FROM t", refusal: "date or time operand"},
		{name: "clickhouse now() + 1 to mysql", from: dClickHouse, to: dMySQL,
			sql: "SELECT now() + 1", refusal: "date or time operand"},
		{name: "MAX of a date + 1 to mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT MAX(CAST(d AS TIMESTAMP)) + 1 FROM t", refusal: "date or time operand"},
		{name: "snowflake TO_DATE - 1 to mariadb", from: dSnowflake, to: dMariaDB,
			sql: "SELECT TO_DATE(s) - 1 FROM t", refusal: "date or time operand"},
		{name: "MAX of a proven date - 1 to mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT COALESCE(CURRENT_DATE, DATE '2026-01-01') - 1", refusal: "date or time operand"},
		{name: "operands proven not dates unchanged", from: dPostgres, to: dMySQL,
			sql:  "SELECT COUNT(*) + 1, a * 2 - 1, -a + 1, CAST(a AS INT) + 1, LENGTH(s) - 1, 1 + 2, 1.5 - 0.5, ROW_NUMBER() OVER (ORDER BY 1) - 1 FROM t",
			want: "SELECT COUNT(*) + 1, a * 2 - 1, -a + 1, CAST(a AS SIGNED) + 1, LENGTH(s) - 1, 1 + 2, 1.5 - 0.5, ROW_NUMBER() OVER (ORDER BY 1) - 1 FROM t"},
		// ROWNUM is a number: the refusal is the one for ROWNUM itself.
		{name: "oracle ROWNUM is a number", from: dOracle, to: dMySQL,
			sql: "SELECT ROWNUM + 1 FROM dual", refusal: "Oracle ROWNUM"},
		{name: "column + 1 between agreeing dialects unchanged", from: dPostgres, to: dOracle,
			sql: "SELECT d + 1 FROM t", want: "SELECT d + 1 FROM t"},
		{name: "column + 1 from a numeric source unchanged", from: dMySQL, to: dPostgres,
			sql: "SELECT d + 1 FROM t", want: "SELECT d + 1 FROM t"},
		{name: "oracle source CURRENT_DATE has a time", from: dOracle, to: dPostgres,
			sql: "SELECT CURRENT_DATE FROM dual", want: "SELECT CURRENT_TIMESTAMP"},
	})
}

// CAST target types MySQL 8.4 and MariaDB 11 reject, checked on both engines
// (#1050).
// ClickHouse returns the type's default value (0, ”) where the other
// engines return NULL: LAG / LEAD past the partition edge and the grouping
// columns of ROLLUP, CUBE and GROUPING SETS subtotal rows (ClickHouse 26.11,
// compared with PostgreSQL 17 and MySQL 8.4) (#1050).
func TestTranspileClickHouseNullDefaults(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "LAG and LEAD get a NULL default", from: dPostgres, to: dClickHouse,
			sql:  "SELECT LAG(v) OVER (ORDER BY id), lead(v, 2) OVER w, LAG(v, 1, 0) OVER (ORDER BY id) FROM t WINDOW w AS (ORDER BY id)",
			want: "SELECT LAG(v, 1, NULL) OVER (ORDER BY id), lead(v, 2, NULL) OVER w, LAG(v, 1, 0) OVER (ORDER BY id) FROM t WINDOW w AS (ORDER BY id)"},
		{name: "LAG from oracle", from: dOracle, to: dClickHouse,
			sql: "SELECT LAG(v) OVER (PARTITION BY g ORDER BY id) FROM t", want: "SELECT LAG(v, 1, NULL) OVER (PARTITION BY g ORDER BY id) FROM t"},
		{name: "clickhouse LAG unchanged between clickhouse", from: dClickHouse, to: dClickHouse,
			sql: "SELECT LAG(v) OVER (ORDER BY id) FROM t", want: "SELECT LAG(v) OVER (ORDER BY id) FROM t"},
		{name: "ROLLUP", from: dPostgres, to: dClickHouse,
			sql: "SELECT g, SUM(v) FROM t GROUP BY ROLLUP (g)", want: "SELECT g, SUM(v) FROM t GROUP BY ROLLUP(g) SETTINGS group_by_use_nulls = 1"},
		{name: "WITH ROLLUP", from: dMySQL, to: dClickHouse,
			sql: "SELECT g, SUM(v) FROM t GROUP BY g WITH ROLLUP", want: "SELECT g, SUM(v) FROM t GROUP BY g WITH ROLLUP SETTINGS group_by_use_nulls = 1"},
		{name: "CUBE in a subquery", from: dPostgres, to: dClickHouse,
			sql:  "SELECT * FROM (SELECT g, a, COUNT(*) AS n FROM t GROUP BY CUBE (g, a)) x UNION ALL SELECT 1, 2, 3",
			want: "SELECT * FROM (SELECT g, a, COUNT(*) AS n FROM t GROUP BY CUBE(g, a)) x UNION ALL SELECT 1, 2, 3 SETTINGS group_by_use_nulls = 1"},
		{name: "GROUPING SETS in a CTE", from: dPostgres, to: dClickHouse,
			sql:  "WITH c AS (SELECT g, SUM(v) AS s FROM t GROUP BY GROUPING SETS ((g), ())) SELECT * FROM c",
			want: "WITH c AS (SELECT g, SUM(v) AS s FROM t GROUP BY GROUPING SETS((g), ())) SELECT * FROM c SETTINGS group_by_use_nulls = 1"},
		{name: "INSERT ... SELECT with ROLLUP", from: dPostgres, to: dClickHouse,
			sql:  "INSERT INTO r SELECT g, SUM(v) FROM t GROUP BY ROLLUP (g)",
			want: "INSERT INTO r SETTINGS group_by_use_nulls = 1 SELECT g, SUM(v) FROM t GROUP BY ROLLUP(g)"},
		{name: "plain GROUP BY unchanged", from: dPostgres, to: dClickHouse,
			sql: "SELECT g, SUM(v) FROM t GROUP BY g", want: "SELECT g, SUM(v) FROM t GROUP BY g"},

		// From ClickHouse: without a default, lag(v) is 0 past the edge over a
		// non-Nullable column and NULL over a Nullable one (ClickHouse 26.11);
		// the tree cannot tell which, so the call is refused. With an explicit
		// default every engine agrees and the call is copied. lagInFrame and
		// leadInFrame exist only in ClickHouse.
		{name: "clickhouse lag without default refused", from: dClickHouse, to: dPostgres,
			sql: "SELECT lag(v) OVER (ORDER BY id) FROM t", refusal: "lag() without a default value"},
		{name: "clickhouse lead with offset refused", from: dClickHouse, to: dMySQL,
			sql: "SELECT lead(v, 2) OVER w FROM t WINDOW w AS (ORDER BY id)", refusal: "lead() without a default value"},
		{name: "clickhouse LAG refused for generic", from: dClickHouse, to: dGeneric,
			sql: "SELECT LAG(v) OVER (ORDER BY id) FROM t", refusal: "LAG() without a default value"},
		{name: "clickhouse lagInFrame refused", from: dClickHouse, to: dPostgres,
			sql: "SELECT lagInFrame(v, 1) OVER (ORDER BY id) FROM t", refusal: "lagInFrame() reads only rows inside the window frame"},
		{name: "clickhouse leadInFrame with default refused", from: dClickHouse, to: dSQLServer,
			sql: "SELECT leadInFrame(v, 1, 0) OVER (ORDER BY id) FROM t", refusal: "leadInFrame() reads only rows inside the window frame"},
		{name: "clickhouse lag with default copied", from: dClickHouse, to: dPostgres,
			sql:  "SELECT lag(v, 1, 0) OVER (ORDER BY id), lead(v, 1, NULL) OVER (ORDER BY id) FROM t",
			want: "SELECT lag(v, 1, 0) OVER (ORDER BY id), lead(v, 1, NULL) OVER (ORDER BY id) FROM t"},
		{name: "clickhouse lagInFrame unchanged between clickhouse", from: dClickHouse, to: dClickHouse,
			sql: "SELECT lagInFrame(v) OVER (ORDER BY id) FROM t", want: "SELECT lagInFrame(v) OVER (ORDER BY id) FROM t"},
	})
}

func TestTranspileMySQLCastTypes(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "INT", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS INT), CAST(a AS BIGINT), a::smallint FROM t", want: "SELECT CAST(a AS SIGNED), CAST(a AS SIGNED), CAST(a AS SIGNED) FROM t"},
		{name: "INT kept for mariadb", from: dPostgres, to: dMariaDB,
			sql: "SELECT CAST(a AS INT), CAST(a AS INTEGER), CAST(a AS BIGINT) FROM t", want: "SELECT CAST(a AS INT), CAST(a AS INTEGER), CAST(a AS SIGNED) FROM t"},
		{name: "VARCHAR(n)", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS VARCHAR(3)), CAST(a AS TEXT), CAST(a AS VARCHAR) FROM t", want: "SELECT CAST(a AS CHAR(3)), CAST(a AS CHAR), CAST(a AS CHAR) FROM t"},
		{name: "VARCHAR(n) kept for mariadb", from: dPostgres, to: dMariaDB,
			sql: "SELECT CAST(a AS VARCHAR(3)), CAST(a AS TEXT) FROM t", want: "SELECT CAST(a AS VARCHAR(3)), CAST(a AS CHAR) FROM t"},
		{name: "NUMERIC(p,s)", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS NUMERIC(5,2)) FROM t", want: "SELECT CAST(a AS DECIMAL(5,2)) FROM t"},
		{name: "NUMERIC without precision", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS NUMERIC) FROM t", refusal: "NUMERIC"},
		{name: "DECIMAL without precision", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS DECIMAL) FROM t", refusal: "DECIMAL"},
		{name: "sqlserver DECIMAL default precision", from: dSQLServer, to: dMySQL,
			sql: "SELECT CAST(a AS DECIMAL) FROM t", want: "SELECT CAST(a AS DECIMAL(18,0)) FROM t"},
		// Oracle's bare DECIMAL and NUMERIC are NUMBER(38,0); its bare NUMBER
		// keeps every digit.
		{name: "oracle DECIMAL default precision", from: dOracle, to: dMySQL,
			sql: "SELECT CAST(a AS DECIMAL), CAST(a AS NUMERIC) FROM t", want: "SELECT CAST(a AS DECIMAL(38,0)), CAST(a AS DECIMAL(38,0)) FROM t"},
		{name: "oracle NUMBER without precision", from: dOracle, to: dMariaDB,
			sql: "SELECT CAST(a AS NUMBER) FROM t", refusal: "NUMBER without a precision keeps every digit"},
		// SQL Server, ClickHouse and SQLite truncate an integer cast (3.7 -> 3)
		// and MySQL and MariaDB round it (4): the operand is truncated first.
		{name: "truncating integer cast to mysql", from: dSQLServer, to: dMySQL,
			sql:  "SELECT CAST(3.7 AS INT), CAST(a AS BIGINT), CAST(7 AS INT), CAST('12' AS INT) FROM t",
			want: "SELECT CAST(TRUNCATE(3.7, 0) AS SIGNED), CAST(TRUNCATE(a, 0) AS SIGNED), CAST(7 AS SIGNED), CAST('12' AS SIGNED) FROM t"},
		{name: "truncating integer cast to mariadb", from: dSQLite, to: dMariaDB,
			sql: "SELECT CAST(a AS INTEGER) FROM t", want: "SELECT CAST(TRUNCATE(a, 0) AS INTEGER) FROM t"},
		{name: "rounding integer cast unchanged", from: dOracle, to: dMySQL,
			sql: "SELECT CAST(a AS INTEGER) FROM t", want: "SELECT CAST(a AS SIGNED) FROM t"},
		// ClickHouse truncates a Decimal cast to its scale (1.555 -> 1.55); its
		// bare Decimal is Decimal(10, 0).
		{name: "clickhouse Decimal truncates", from: dClickHouse, to: dMySQL,
			sql:  "SELECT CAST(a AS Decimal(10, 2)), CAST(a AS Decimal), CAST(5 AS Decimal(10, 2)) FROM t",
			want: "SELECT CAST(TRUNCATE(a, 2) AS DECIMAL(10,2)), CAST(TRUNCATE(a, 0) AS DECIMAL(10,0)), CAST(5 AS DECIMAL(10,2)) FROM t"},
		{name: "sqlite DECIMAL ignores its precision", from: dSQLite, to: dMySQL,
			sql: "SELECT CAST(a AS DECIMAL(10,2)) FROM t", refusal: "keeps every digit whatever precision"},
		{name: "float widths", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS REAL), CAST(a AS FLOAT), CAST(a AS DOUBLE PRECISION) FROM t", want: "SELECT CAST(a AS FLOAT), CAST(a AS DOUBLE), CAST(a AS DOUBLE) FROM t"},
		{name: "float widths mariadb", from: dPostgres, to: dMariaDB,
			sql: "SELECT CAST(a AS REAL), CAST(a AS DOUBLE PRECISION) FROM t", want: "SELECT CAST(a AS FLOAT), CAST(a AS DOUBLE) FROM t"},
		{name: "TIMESTAMP", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS TIMESTAMP) FROM t", want: "SELECT CAST(a AS DATETIME(6)) FROM t"},
		{name: "BOOLEAN", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS BOOLEAN) FROM t", refusal: "BOOLEAN"},
		{name: "accepted types unchanged", from: dPostgres, to: dMySQL,
			sql: "SELECT CAST(a AS CHAR(3)), CAST(a AS DATE), CAST(a AS DECIMAL(5,2)) FROM t", want: "SELECT CAST(a AS CHAR(3)), CAST(a AS DATE), CAST(a AS DECIMAL(5,2)) FROM t"},
	})
}

// MySQL DIV is integer division truncating toward zero, also for decimal
// operands (7.5 DIV 2 = 3, -7 DIV 2 = -3); checked on every engine (#1050).
func TestTranspileIntegerDivision(t *testing.T) {
	runGapCases(t, []gapCase{
		// / of two whole numbers truncates in PostgreSQL, SQL Server and
		// SQLite (7 / 2 = 3) and divides exactly elsewhere (3.5).
		{name: "slash integers to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT 7 / 2, -7 / 2, 7 / 2 / 2, 100 / (7 / 2), CAST(n AS INT) / 4 FROM t",
			want: "SELECT 7 DIV 2, -7 DIV 2, 7 DIV 2 DIV 2, 100 DIV (7 DIV 2), CAST(n AS SIGNED) DIV 4 FROM t"},
		{name: "slash integers to clickhouse", from: dSQLServer, to: dClickHouse,
			sql: "SELECT (1 + 6) / 2 * 3", want: "SELECT (1 + 6) DIV 2 * 3"},
		{name: "slash integers to oracle", from: dSQLite, to: dOracle,
			sql:  "SELECT 7 / 2 / 2, 6 / (1 + 2)",
			want: "SELECT TRUNC(TRUNC(7 / 2) / 2), TRUNC(6 / (1 + 2)) FROM DUAL"},
		// Snowflake and BigQuery divide exactly, Redshift truncates like
		// PostgreSQL (from their documentation).
		{name: "slash integers to snowflake", from: dPostgres, to: dSnowflake,
			sql: "SELECT 7 / 2 / 2, -7 / 2", want: "SELECT TRUNC(TRUNC(7 / 2) / 2), TRUNC(-7 / 2)"},
		{name: "slash integers to bigquery", from: dSQLServer, to: dBigQuery,
			sql: "SELECT 7 / 2 / 2, a / 2 FROM t", want: "SELECT DIV(DIV(7, 2), 2), a / 2 FROM t"},
		{name: "slash integers from redshift to mysql", from: dRedshift, to: dMySQL,
			sql: "SELECT 7 / 2", want: "SELECT 7 DIV 2"},
		{name: "slash integers from redshift to bigquery", from: dRedshift, to: dBigQuery,
			sql: "SELECT 7 / 2", want: "SELECT DIV(7, 2)"},
		{name: "slash between truncating dialects unchanged", from: dRedshift, to: dPostgres,
			sql: "SELECT 7 / 2", want: "SELECT 7 / 2"},
		{name: "slash from exact division to redshift", from: dSnowflake, to: dRedshift,
			sql: "SELECT 7 / 2", want: "SELECT 7 * 1.0 / 2"},
		{name: "slash from bigquery to redshift", from: dBigQuery, to: dRedshift,
			sql: "SELECT 7 / 2", want: "SELECT 7 * 1.0 / 2"},
		{name: "slash columns unchanged", from: dPostgres, to: dMySQL,
			sql: "SELECT a / b, a / 2, 7.0 / 2 FROM t", want: "SELECT a / b, a / 2, 7.0 / 2 FROM t"},
		// The reverse: / divides exactly in MySQL, MariaDB, Oracle, ClickHouse
		// (7 / 2 = 3.5); the dividend becomes a decimal for PostgreSQL, SQL
		// Server and SQLite.
		{name: "slash from exact division to pg", from: dMySQL, to: dPostgres,
			sql:  "SELECT 7 / 2, -7 / 2, 7 / 2 / 2, (1 + 6) / 2, 2 * 7 / 4, 7 % 3 / 2, (7 DIV 2) / 2, a / 2 FROM t",
			want: "SELECT 7 * 1.0 / 2, -7 * 1.0 / 2, 7 * 1.0 / 2 / 2, (1 + 6) * 1.0 / 2, 2 * 7 * 1.0 / 4, 7 % 3 * 1.0 / 2, (DIV(7, 2)) * 1.0 / 2, a / 2 FROM t"},
		{name: "slash from exact division to sqlserver", from: dOracle, to: dSQLServer,
			sql: "SELECT CAST(7 AS INTEGER) / 2 FROM dual", want: "SELECT CAST(7 AS INTEGER) * 1.0 / 2"},
		{name: "DIV then slash to sqlserver", from: dMySQL, to: dSQLServer,
			sql: "SELECT (7 DIV 2) / 2", want: "SELECT (7 / 2) * 1.0 / 2"},
		{name: "slash from exact division to sqlite", from: dClickHouse, to: dSQLite,
			sql: "SELECT 7 / 2", want: "SELECT 7 * 1.0 / 2"},
		{name: "slash between exact dialects unchanged", from: dMySQL, to: dOracle,
			sql: "SELECT 7 / 2 FROM dual", want: "SELECT 7 / 2 FROM dual"},
		{name: "pg", from: dMySQL, to: dPostgres,
			sql: "SELECT a DIV b FROM t", want: "SELECT DIV(a, b) FROM t"},
		{name: "sqlserver integers", from: dMySQL, to: dSQLServer,
			sql: "SELECT 7 DIV 2", want: "SELECT 7 / 2"},
		{name: "sqlserver unknown", from: dMySQL, to: dSQLServer,
			sql: "SELECT a DIV b FROM t", want: "SELECT CAST(a / b AS BIGINT) FROM t"},
		{name: "oracle", from: dMySQL, to: dOracle,
			sql: "SELECT a DIV b FROM t", want: "SELECT TRUNC(a / b) FROM t"},
		{name: "sqlite", from: dMySQL, to: dSQLite,
			sql: "SELECT a DIV b FROM t", want: "SELECT CAST(a / b AS INTEGER) FROM t"},
		{name: "snowflake", from: dMySQL, to: dSnowflake,
			sql: "SELECT a DIV b FROM t", want: "SELECT TRUNC(a / b) FROM t"},
		{name: "clickhouse keeps DIV", from: dMySQL, to: dClickHouse,
			sql: "SELECT a DIV b FROM t", want: "SELECT a DIV b FROM t"},
		{name: "mariadb keeps DIV", from: dMySQL, to: dMariaDB,
			sql: "SELECT a DIV b FROM t", want: "SELECT a DIV b FROM t"},
		{name: "clickhouse source", from: dClickHouse, to: dPostgres,
			sql: "SELECT a DIV b FROM t", want: "SELECT DIV(a, b) FROM t"},
		{name: "nested", from: dMySQL, to: dPostgres,
			sql: "SELECT c - a DIV b * 2 FROM t", want: "SELECT c - DIV(a, b) * 2 FROM t"},
	})
}
