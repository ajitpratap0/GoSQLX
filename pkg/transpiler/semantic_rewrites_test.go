// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

const (
	dBigQuery = keywords.DialectBigQuery
	dRedshift = keywords.DialectRedshift
)

// Default NULL placement differs between engines (#1050): NULL sorts as the
// largest value in PostgreSQL, Oracle, Snowflake and Redshift, as the smallest
// in MySQL, MariaDB, SQL Server, SQLite and BigQuery, and last in either
// direction in ClickHouse. Transpile writes the source's placement explicitly
// when the target's default differs: NULLS FIRST/LAST where the target has it,
// a leading CASE sort key where it does not. Every expected output below was
// run on the source and target engines and returned the same rows.
func TestTranspileNullOrdering(t *testing.T) {
	runGapCases(t, []gapCase{
		// Defaults agree: unchanged.
		{name: "pg to oracle unchanged", from: dPostgres, to: dOracle,
			sql: "SELECT a FROM t ORDER BY a, b DESC", want: "SELECT a FROM t ORDER BY a, b DESC"},
		{name: "pg to snowflake unchanged", from: dPostgres, to: dSnowflake,
			sql: "SELECT a FROM t ORDER BY a, b DESC", want: "SELECT a FROM t ORDER BY a, b DESC"},
		{name: "mysql to sqlserver unchanged", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t ORDER BY a, b DESC", want: "SELECT a FROM t ORDER BY a, b DESC"},
		{name: "mysql to mariadb unchanged", from: dMySQL, to: dMariaDB,
			sql: "SELECT a FROM t ORDER BY a, b DESC", want: "SELECT a FROM t ORDER BY a, b DESC"},
		{name: "pg to clickhouse ASC unchanged", from: dPostgres, to: dClickHouse,
			sql: "SELECT a FROM t ORDER BY a", want: "SELECT a FROM t ORDER BY a"},
		{name: "generic source unchanged", from: dGeneric, to: dMySQL,
			sql: "SELECT a FROM t ORDER BY a", want: "SELECT a FROM t ORDER BY a"},

		// ORDER BY NULL sorts nothing: PostgreSQL and SQL Server reject it
		// and the others ignore it, so a statement-level NULL key is dropped.
		// A window's is kept (SQL Server needs a key there), without a NULLS
		// clause or CASE key, as is a call that never returns NULL.
		{name: "ORDER BY NULL dropped for mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT a FROM t ORDER BY NULL", want: "SELECT a FROM t"},
		{name: "MySQL ORDER BY NULL dropped for postgres", from: dMySQL, to: dPostgres,
			sql: "SELECT a FROM t GROUP BY a ORDER BY NULL", want: "SELECT a FROM t GROUP BY a"},
		{name: "ORDER BY NULL dropped for sqlserver", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t ORDER BY NULL, a LIMIT 5 OFFSET 2", want: "SELECT a FROM t ORDER BY a OFFSET 2 ROWS FETCH NEXT 5 ROWS ONLY"},
		{name: "set operation ORDER BY NULL dropped", from: dMySQL, to: dPostgres,
			sql: "SELECT a FROM t UNION SELECT b FROM u ORDER BY NULL", want: "SELECT a FROM t UNION SELECT b FROM u"},
		{name: "window ORDER BY NULL kept", from: dMySQL, to: dPostgres,
			sql: "SELECT ROW_NUMBER() OVER (ORDER BY NULL) FROM t", want: "SELECT ROW_NUMBER() OVER (ORDER BY NULL) FROM t"},
		{name: "explicit NULLS on a window NULL dropped for mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT ROW_NUMBER() OVER (ORDER BY NULL NULLS FIRST) FROM t", want: "SELECT ROW_NUMBER() OVER (ORDER BY NULL) FROM t"},
		{name: "random() gets no CASE key", from: dPostgres, to: dSQLServer,
			sql: "SELECT a FROM t ORDER BY random(), a", want: "SELECT a FROM t ORDER BY random(), CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "RAND() gets no NULLS clause", from: dMySQL, to: dPostgres,
			sql: "SELECT a FROM t ORDER BY RAND()", want: "SELECT a FROM t ORDER BY RAND()"},
		// A position in a derived-table wrapper is spelled as its column.
		{name: "derived wrapper position spelled as the column", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a, b FROM t INTERSECT SELECT c, d FROM u ORDER BY 2 DESC",
			want: "SELECT * FROM (SELECT a, b FROM t INTERSECT SELECT c, d FROM u) ordered ORDER BY CASE WHEN b IS NULL THEN 0 ELSE 1 END, b DESC"},

		// Targets with NULLS FIRST/LAST.
		{name: "mysql to pg", from: dMySQL, to: dPostgres,
			sql:  "SELECT a FROM t ORDER BY a, b DESC",
			want: "SELECT a FROM t ORDER BY a NULLS FIRST, b DESC NULLS LAST"},
		{name: "sqlserver to oracle", from: dSQLServer, to: dOracle,
			sql:  "SELECT a FROM t ORDER BY a DESC",
			want: "SELECT a FROM t ORDER BY a DESC NULLS LAST"},
		{name: "pg to sqlite", from: dPostgres, to: dSQLite,
			sql:  "SELECT a FROM t ORDER BY a, b DESC",
			want: "SELECT a FROM t ORDER BY a NULLS LAST, b DESC NULLS FIRST"},
		{name: "pg to clickhouse DESC", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t ORDER BY a DESC",
			want: "SELECT a FROM t ORDER BY a DESC NULLS FIRST"},
		{name: "clickhouse to pg DESC", from: dClickHouse, to: dPostgres,
			sql:  "SELECT a FROM t ORDER BY a, b DESC",
			want: "SELECT a FROM t ORDER BY a, b DESC NULLS LAST"},
		{name: "clickhouse to mysql ASC", from: dClickHouse, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "explicit NULLS kept for pg", from: dSQLite, to: dPostgres,
			sql:  "SELECT a FROM t ORDER BY a NULLS LAST",
			want: "SELECT a FROM t ORDER BY a NULLS LAST"},
		{name: "mysql to bigquery unchanged", from: dMySQL, to: dBigQuery,
			sql: "SELECT a FROM t ORDER BY a", want: "SELECT a FROM t ORDER BY a"},
		{name: "pg to bigquery", from: dPostgres, to: dBigQuery,
			sql: "SELECT a FROM t ORDER BY a", want: "SELECT a FROM t ORDER BY a NULLS LAST"},
		{name: "mysql to redshift", from: dMySQL, to: dRedshift,
			sql: "SELECT a FROM t ORDER BY a", want: "SELECT a FROM t ORDER BY a NULLS FIRST"},

		// Targets without NULLS FIRST/LAST: a leading CASE key.
		{name: "pg to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a, b DESC",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a, CASE WHEN b IS NULL THEN 0 ELSE 1 END, b DESC"},
		{name: "pg to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t ORDER BY a",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "explicit NULLS that match the target default are dropped", from: dPostgres, to: dMariaDB,
			sql:  "SELECT a FROM t ORDER BY a NULLS FIRST, b DESC NULLS LAST",
			want: "SELECT a FROM t ORDER BY a, b DESC"},
		{name: "explicit NULLS that differ become a CASE key", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t ORDER BY a DESC NULLS FIRST",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC"},
		// IS binds tighter than OR, AND, NOT (and, in MySQL/MariaDB, BETWEEN):
		// the CASE key must test the whole sort key, so it is parenthesized.
		// Checked live on MySQL 8.4 and MariaDB 11 against PostgreSQL.
		{name: "OR sort key parenthesized in the NULL test", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a OR b",
			want: "SELECT a FROM t ORDER BY CASE WHEN (a OR b) IS NULL THEN 1 ELSE 0 END, a OR b"},
		{name: "AND sort key parenthesized in the NULL test", from: dPostgres, to: dMariaDB,
			sql:  "SELECT a FROM t ORDER BY a AND b DESC",
			want: "SELECT a FROM t ORDER BY CASE WHEN (a AND b) IS NULL THEN 0 ELSE 1 END, a AND b DESC"},
		{name: "NOT sort key parenthesized in the NULL test", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY NOT a",
			want: "SELECT a FROM t ORDER BY CASE WHEN (NOT a) IS NULL THEN 1 ELSE 0 END, NOT a"},
		{name: "BETWEEN sort key parenthesized in the NULL test", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a BETWEEN 1 AND 2",
			want: "SELECT a FROM t ORDER BY CASE WHEN (a BETWEEN 1 AND 2) IS NULL THEN 1 ELSE 0 END, a BETWEEN 1 AND 2"},
		{name: "comparison sort key parenthesized in the NULL test", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a = b",
			want: "SELECT a FROM t ORDER BY CASE WHEN (a = b) IS NULL THEN 1 ELSE 0 END, a = b"},
		{name: "arithmetic sort key left bare in the NULL test", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t ORDER BY a + b, -a",
			want: "SELECT a FROM t ORDER BY CASE WHEN a + b IS NULL THEN 1 ELSE 0 END, a + b, CASE WHEN -a IS NULL THEN 1 ELSE 0 END, -a"},
		{name: "explicit NULLS from sqlite to mysql", from: dSQLite, to: dMySQL,
			sql:  "SELECT a FROM t ORDER BY a NULLS LAST",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "positional key resolves to the select expression", from: dPostgres, to: dMySQL,
			sql:  "SELECT a, b * 2 AS c FROM t ORDER BY 2",
			want: "SELECT a, b * 2 AS c FROM t ORDER BY CASE WHEN b * 2 IS NULL THEN 1 ELSE 0 END, 2"},
		{name: "alias key resolves to the select expression", from: dPostgres, to: dSQLServer,
			sql:  "SELECT b + 1 AS c FROM t ORDER BY c DESC",
			want: "SELECT b + 1 AS c FROM t ORDER BY CASE WHEN b + 1 IS NULL THEN 0 ELSE 1 END, c DESC"},
		{name: "alias that shadows a column resolves to the alias", from: dPostgres, to: dMySQL,
			sql:  "SELECT id AS v FROM t ORDER BY v",
			want: "SELECT id AS v FROM t ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, v"},
		{name: "aggregate alias", from: dPostgres, to: dMariaDB,
			sql:  "SELECT g, MAX(v) AS m FROM t GROUP BY g ORDER BY m",
			want: "SELECT g, MAX(v) AS m FROM t GROUP BY g ORDER BY CASE WHEN MAX(v) IS NULL THEN 1 ELSE 0 END, m"},
		{name: "window ORDER BY", from: dPostgres, to: dMySQL,
			sql:  "SELECT ROW_NUMBER() OVER (PARTITION BY g ORDER BY a DESC) AS rn FROM t",
			want: "SELECT ROW_NUMBER() OVER (PARTITION BY g ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC) AS rn FROM t"},
		{name: "named window", from: dPostgres, to: dMySQL,
			sql:  "SELECT ROW_NUMBER() OVER w FROM t WINDOW w AS (ORDER BY a)",
			want: "SELECT ROW_NUMBER() OVER w FROM t WINDOW w AS (ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a)"},
		{name: "window ORDER BY to pg", from: dMySQL, to: dPostgres,
			sql:  "SELECT ROW_NUMBER() OVER (ORDER BY a) FROM t",
			want: "SELECT ROW_NUMBER() OVER (ORDER BY a NULLS FIRST) FROM t"},
		{name: "aggregate ORDER BY", from: dPostgres, to: dMySQL,
			sql:  "SELECT GROUP_CONCAT(a ORDER BY b) FROM t",
			want: "SELECT GROUP_CONCAT(a ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t"},
		{name: "aggregate ORDER BY to pg", from: dMySQL, to: dPostgres,
			sql:  "SELECT STRING_AGG(a, ',' ORDER BY b DESC) FROM t",
			want: "SELECT STRING_AGG(a, ',' ORDER BY b DESC NULLS LAST) FROM t"},
		{name: "WITHIN GROUP string aggregate", from: dOracle, to: dSQLServer,
			sql:  "SELECT STRING_AGG(a, ',') WITHIN GROUP (ORDER BY b) FROM t",
			want: "SELECT STRING_AGG(a, ',') WITHIN GROUP (ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t"},
		{name: "percentile ignores NULLs", from: dPostgres, to: dSQLServer,
			sql:  "SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY a) OVER () FROM t",
			want: "SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY a) OVER () FROM t"},
		{name: "subquery ORDER BY", from: dPostgres, to: dMySQL,
			sql:  "SELECT * FROM (SELECT a FROM t ORDER BY a LIMIT 5) AS s",
			want: "SELECT * FROM (SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT 5) s"},
		{name: "union ORDER BY to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1",
			want: "SELECT a FROM t UNION SELECT b FROM u ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, 1"},
		{name: "union ORDER BY alias to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT a AS x FROM t UNION SELECT b FROM u ORDER BY x DESC",
			want: "SELECT a AS x FROM t UNION SELECT b FROM u ORDER BY CASE WHEN x IS NULL THEN 0 ELSE 1 END, x DESC"},
		{name: "DISTINCT column to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT DISTINCT a FROM t ORDER BY a",
			want: "SELECT DISTINCT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "DISTINCT expression to mariadb", from: dPostgres, to: dMariaDB,
			sql:  "SELECT DISTINCT a * 2 AS x FROM t ORDER BY x",
			want: "SELECT DISTINCT a * 2 AS x FROM t ORDER BY CASE WHEN a * 2 IS NULL THEN 1 ELSE 0 END, x"},
		// SQL Server sorts a set operation or SELECT DISTINCT only by
		// select-list items (Msg 104, 145) and MySQL a SELECT DISTINCT only by
		// selected columns (error 3065): the query is sorted as a derived table.
		{name: "DISTINCT to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT a FROM t ORDER BY a",
			want: "SELECT * FROM (SELECT DISTINCT a FROM t) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "DISTINCT with CTE and limit to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "WITH c AS (SELECT a FROM t) SELECT DISTINCT a AS x FROM c ORDER BY 1 DESC LIMIT 3",
			want: "WITH c AS (SELECT a FROM t) SELECT TOP 3 * FROM (SELECT DISTINCT a AS x FROM c) ordered ORDER BY CASE WHEN x IS NULL THEN 0 ELSE 1 END, x DESC"},
		{name: "union to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY a",
			want: "SELECT * FROM (SELECT a FROM t UNION SELECT b FROM u) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "union with limit to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t UNION ALL SELECT b FROM u ORDER BY 1 LIMIT 5 OFFSET 2",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL SELECT b FROM u) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a OFFSET 2 ROWS FETCH NEXT 5 ROWS ONLY"},
		{name: "union in derived table to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT * FROM (SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 5) x",
			want: "SELECT * FROM (SELECT TOP 5 * FROM (SELECT a FROM t UNION SELECT b FROM u) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a) x"},
		{name: "union whose defaults agree stays", from: dMySQL, to: dSQLServer,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1",
			want: "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1"},
		{name: "DISTINCT expression to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT DISTINCT a * 2 AS x FROM t ORDER BY x",
			want: "SELECT * FROM (SELECT DISTINCT a * 2 AS x FROM t) ordered ORDER BY CASE WHEN x IS NULL THEN 1 ELSE 0 END, x"},
		// In the derived table only the result column names bind: every key is
		// spelled as the column it sorts (checked on SQL Server and MySQL).
		{name: "DISTINCT qualified key with a join to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT s.a FROM s JOIN t ON s.id = t.id ORDER BY s.a DESC",
			want: "SELECT * FROM (SELECT DISTINCT s.a FROM s INNER JOIN t ON s.id = t.id) ordered ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC"},
		{name: "DISTINCT qualified key of an aliased column to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT t.a AS x FROM t ORDER BY t.a",
			want: "SELECT * FROM (SELECT DISTINCT t.a AS x FROM t) ordered ORDER BY CASE WHEN x IS NULL THEN 1 ELSE 0 END, x"},
		{name: "DISTINCT repeated column key dropped for sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT a FROM t ORDER BY t.a, a DESC",
			want: "SELECT * FROM (SELECT DISTINCT a FROM t) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "DISTINCT expression key names its alias", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT a + 1 AS b, c FROM t ORDER BY a + 1, t.c DESC",
			want: "SELECT * FROM (SELECT DISTINCT a + 1 AS b, c FROM t) ordered ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b, CASE WHEN c IS NULL THEN 0 ELSE 1 END, c DESC"},
		{name: "DISTINCT expression key names its alias for mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT DISTINCT a * 2 AS b FROM t ORDER BY a * 2 DESC",
			want: "SELECT * FROM (SELECT DISTINCT a * 2 AS b FROM t) ordered ORDER BY CASE WHEN b IS NULL THEN 0 ELSE 1 END, b DESC"},
		{name: "DISTINCT star with a qualified key", from: dPostgres, to: dSQLServer,
			sql:  "SELECT DISTINCT * FROM t ORDER BY t.a",
			want: "SELECT * FROM (SELECT DISTINCT * FROM t) ordered ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "union qualified key to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT t.a FROM t UNION SELECT a FROM u ORDER BY t.a DESC",
			want: "SELECT * FROM (SELECT t.a FROM t UNION SELECT a FROM u) ordered ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC"},
		{name: "union qualified key to mysql", from: dPostgres, to: dMySQL,
			sql:  "SELECT t.a FROM t UNION SELECT a FROM u ORDER BY t.a DESC",
			want: "SELECT t.a FROM t UNION SELECT a FROM u ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC"},
		{name: "literal window key unchanged", from: dPostgres, to: dMySQL,
			sql:  "SELECT ROW_NUMBER() OVER (ORDER BY 1) FROM t",
			want: "SELECT ROW_NUMBER() OVER (ORDER BY 1) FROM t"},

		// No faithful form: refused.
		{name: "positional star", from: dPostgres, to: dMySQL,
			sql: "SELECT * FROM t ORDER BY 1", refusal: "NULL ordering"},
		{name: "union unnamed column to sqlserver", from: dPostgres, to: dSQLServer,
			sql: "SELECT a + 1 FROM t UNION SELECT b FROM u ORDER BY 1", refusal: "NULL ordering"},
		{name: "union repeated column to sqlserver", from: dPostgres, to: dSQLServer,
			sql: "SELECT a, a FROM t UNION SELECT b, c FROM u ORDER BY 1", refusal: "NULL ordering"},
		{name: "DISTINCT INTO to sqlserver", from: dPostgres, to: dSQLServer,
			sql: "SELECT DISTINCT a INTO x FROM t ORDER BY a", refusal: "NULL ordering"},
		{name: "union expression column to mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT a + 1 FROM t UNION SELECT b FROM u ORDER BY 1", refusal: "NULL ordering"},
		{name: "DISTINCT unnamed expression to sqlserver", from: dPostgres, to: dSQLServer,
			sql: "SELECT DISTINCT a + 1 FROM t ORDER BY a + 1", refusal: "unnamed expression"},
		{name: "DISTINCT unnamed expression to mysql", from: dPostgres, to: dMySQL,
			sql: "SELECT DISTINCT a + 1 FROM t ORDER BY a + 1", refusal: "unnamed expression"},
		{name: "DISTINCT key that is no result column", from: dPostgres, to: dSQLServer,
			sql: "SELECT DISTINCT a FROM t ORDER BY b", refusal: "names no result column"},
	})
}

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
