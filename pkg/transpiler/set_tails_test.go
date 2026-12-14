// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import "testing"

// The ORDER BY / LIMIT written after a set operation sorts and limits the
// whole result in PostgreSQL, MySQL, MariaDB, Oracle, SQLite and at the top
// level of SQL Server, but only the last SELECT in ClickHouse (checked on
// ClickHouse 26.11: SELECT 3 UNION ALL SELECT 1 ... ORDER BY x LIMIT 1 keeps
// every row of the first SELECT) and in a SQL Server derived table, CTE or
// subquery (checked on SQL Server: SELECT * FROM (SELECT 1 AS a UNION SELECT 3
// ORDER BY a OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY) x returns 1 and 3). #1050.
func TestTranspileSetOperationTailScope(t *testing.T) {
	runGapCases(t, []gapCase{
		// ClickHouse target: the whole result is sorted as a derived table.
		{name: "order and limit to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered ORDER BY a LIMIT 1"},
		{name: "limit only to clickhouse", from: dMySQL, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u LIMIT 1",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered LIMIT 1"},
		{name: "DESC with offset to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a DESC LIMIT 2 OFFSET 1",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered ORDER BY a DESC NULLS FIRST LIMIT 2 OFFSET 1"},
		// A position becomes the name of the column it sorts.
		{name: "qualified and positional keys to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT t.a, b AS c FROM t UNION ALL SELECT a, b FROM u ORDER BY t.a, 2",
			want: "SELECT * FROM (SELECT t.a, b AS c FROM t UNION ALL SELECT a, b FROM u) ordered ORDER BY a, c"},
		{name: "parenthesized set operation to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "(SELECT a FROM t UNION ALL SELECT a FROM u) ORDER BY a",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered ORDER BY a"},
		{name: "CTE scope kept to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "WITH c AS (SELECT 1 AS a) SELECT a FROM c UNION ALL SELECT a FROM c ORDER BY a",
			want: "WITH c AS (SELECT 1 AS a) SELECT * FROM (SELECT a FROM c UNION ALL SELECT a FROM c) ordered ORDER BY a"},
		{name: "set operation in a derived table to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1) s",
			want: "SELECT * FROM (SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered ORDER BY a LIMIT 1) s"},
		{name: "TOP branch and set ORDER BY to clickhouse", from: dSQLServer, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT TOP 1 a FROM u ORDER BY a",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL (SELECT a FROM u LIMIT 1)) ordered ORDER BY a NULLS FIRST"},
		{name: "branch limit unchanged to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1)",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1)"},
		{name: "no tail unchanged to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u",
			want: "SELECT a FROM t UNION ALL SELECT a FROM u"},
		{name: "key that is no result column to clickhouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT a FROM t UNION SELECT a FROM u ORDER BY b", refusal: "names no result column"},

		// ClickHouse source: the clauses belong to the last SELECT.
		{name: "clickhouse last branch to pg", from: dClickHouse, to: dPostgres,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1)"},
		{name: "clickhouse last branch limit to mysql", from: dClickHouse, to: dMySQL,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT 1)"},
		{name: "clickhouse last branch of three to pg", from: dClickHouse, to: dPostgres,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u UNION ALL SELECT a FROM v LIMIT 2 OFFSET 1",
			want: "SELECT a FROM t UNION ALL SELECT a FROM u UNION ALL (SELECT a FROM v LIMIT 2 OFFSET 1)"},
		{name: "clickhouse last branch to oracle", from: dClickHouse, to: dOracle,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a FETCH FIRST 1 ROW ONLY)"},
		{name: "clickhouse last branch to sqlserver", from: dClickHouse, to: dSQLServer,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL SELECT * FROM (SELECT TOP 1 a FROM u ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a) operand"},
		{name: "clickhouse last branch to sqlite", from: dClickHouse, to: dSQLite,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL SELECT * FROM (SELECT a FROM u ORDER BY a NULLS LAST LIMIT 1) operand"},
		{name: "clickhouse last branch ORDER BY to pg", from: dClickHouse, to: dPostgres,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a)"},
		{name: "clickhouse last branch ORDER BY to sqlserver", from: dClickHouse, to: dSQLServer,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u)"},
		{name: "clickhouse in a derived table to pg", from: dClickHouse, to: dPostgres,
			sql:  "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u LIMIT 1) s",
			want: "SELECT * FROM (SELECT a FROM t UNION ALL (SELECT a FROM u LIMIT 1)) s"},
		{name: "clickhouse identity unchanged", from: dClickHouse, to: dClickHouse,
			sql:  "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1",
			want: "SELECT a FROM t UNION ALL SELECT a FROM u ORDER BY a LIMIT 1"},

		// SQL Server target: a set operation below the top level is sorted
		// as a derived table, so its ORDER BY and row limit keep their scope.
		{name: "set operation in a derived table to sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "SELECT * FROM (SELECT a FROM t UNION SELECT a FROM u ORDER BY a LIMIT 5) x",
			want: "SELECT * FROM (SELECT TOP 5 * FROM (SELECT a FROM t UNION SELECT a FROM u) ordered ORDER BY a) x"},
		{name: "set operation in a CTE to sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "WITH c AS (SELECT a FROM t UNION SELECT a FROM u ORDER BY a LIMIT 5 OFFSET 1) SELECT a FROM c",
			want: "WITH c AS (SELECT * FROM (SELECT a FROM t UNION SELECT a FROM u) ordered ORDER BY a OFFSET 1 ROWS FETCH NEXT 5 ROWS ONLY) SELECT a FROM c"},
		{name: "set operation in IN to sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "SELECT 1 FROM v WHERE a IN (SELECT a FROM t UNION SELECT a FROM u ORDER BY a LIMIT 1)",
			want: "SELECT 1 FROM v WHERE a IN (SELECT TOP 1 * FROM (SELECT a FROM t UNION SELECT a FROM u) ordered ORDER BY a)"},
		{name: "top-level set operation stays to sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "SELECT a FROM t UNION SELECT a FROM u ORDER BY a LIMIT 5",
			want: "SELECT a FROM t UNION SELECT a FROM u ORDER BY a OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY"},
		{name: "INSERT source set operation stays to sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "INSERT INTO w SELECT a FROM t UNION SELECT a FROM u ORDER BY a LIMIT 5",
			want: "INSERT INTO w SELECT a FROM t UNION SELECT a FROM u ORDER BY a OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY"},
		{name: "derived set operation with unnamed column to sqlserver", from: dMySQL, to: dSQLServer,
			sql: "SELECT * FROM (SELECT a + 1 FROM t UNION SELECT a FROM u ORDER BY 1 LIMIT 5) x", refusal: "unnamed expression"},

		// SQL Server source: below the top level the clauses belong to the
		// last SELECT.
		{name: "sqlserver derived set operation to pg", from: dSQLServer, to: dPostgres,
			sql:  "SELECT * FROM (SELECT a FROM t UNION SELECT a FROM u ORDER BY a OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY) x",
			want: "SELECT * FROM (SELECT a FROM t UNION (SELECT a FROM u ORDER BY a NULLS FIRST OFFSET 0 ROWS FETCH NEXT 1 ROW ONLY)) x"},
		{name: "sqlserver top-level set operation to pg", from: dSQLServer, to: dPostgres,
			sql:  "SELECT a FROM t UNION SELECT a FROM u ORDER BY a OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY",
			want: "SELECT a FROM t UNION SELECT a FROM u ORDER BY a NULLS FIRST OFFSET 0 ROWS FETCH NEXT 1 ROW ONLY"},

		// A parenthesized operand with its own ORDER BY or row limit, which
		// SQL Server and SQLite reject in a set operation (and Oracle without
		// a row limit), becomes a derived table; an ORDER BY without a row
		// limit sorts nothing the set operation keeps and is dropped there.
		{name: "operand with limit to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1)",
			want: "SELECT a FROM t UNION ALL SELECT * FROM (SELECT TOP 1 a FROM u ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a) operand"},
		// A later operand's column names name nothing; SQL Server needs them
		// in a derived table (Msg 8155), so unnamed ones get one.
		{name: "later operand columns named for sqlserver", from: dMySQL, to: dSQLServer,
			sql:  "(SELECT id, 'order' AS kind FROM orders ORDER BY id DESC LIMIT 5) UNION ALL (SELECT id, 'refund' FROM refunds ORDER BY id DESC LIMIT 5)",
			want: "SELECT * FROM (SELECT TOP 5 id, 'order' AS kind FROM orders ORDER BY id DESC) operand UNION ALL SELECT * FROM (SELECT TOP 5 id, 'refund' AS c2 FROM refunds ORDER BY id DESC) operand"},
		{name: "first operand unnamed column refused for sqlserver", from: dMySQL, to: dSQLServer,
			sql: "(SELECT id, 'order' FROM orders ORDER BY id DESC LIMIT 5) UNION ALL SELECT id, kind FROM refunds", refusal: "unnamed expression"},
		// DISTINCT is the default quantifier: SQL Server and SQLite reject
		// it written out, BigQuery requires it.
		{name: "union distinct to sqlserver", from: dClickHouse, to: dSQLServer,
			sql: "SELECT a FROM t UNION DISTINCT SELECT b FROM u", want: "SELECT a FROM t UNION SELECT b FROM u"},
		{name: "intersect distinct to sqlite", from: dMySQL, to: dSQLite,
			sql: "SELECT a FROM t INTERSECT DISTINCT SELECT b FROM u", want: "SELECT a FROM t INTERSECT SELECT b FROM u"},
		{name: "union to bigquery", from: dPostgres, to: dBigQuery,
			sql: "SELECT a FROM t UNION SELECT b FROM u EXCEPT SELECT c FROM v", want: "SELECT a FROM t UNION DISTINCT SELECT b FROM u EXCEPT DISTINCT SELECT c FROM v"},
		// ClickHouse rejects a bare UNION and reads a bare INTERSECT or
		// EXCEPT as ALL (ClickHouse 26.11): the quantifier is written out.
		{name: "bare set operators to clickhouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM t UNION SELECT b FROM u INTERSECT SELECT c FROM v EXCEPT SELECT d FROM w",
			want: "SELECT a FROM t UNION DISTINCT SELECT b FROM u INTERSECT DISTINCT SELECT c FROM v EXCEPT DISTINCT SELECT d FROM w"},
		{name: "bare union with tail to clickhouse", from: dMySQL, to: dClickHouse,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY a LIMIT 2",
			want: "SELECT * FROM (SELECT a FROM t UNION DISTINCT SELECT b FROM u) ordered ORDER BY a NULLS FIRST LIMIT 2"},
		{name: "oracle MINUS to clickhouse", from: dOracle, to: dClickHouse,
			sql: "SELECT a FROM t MINUS SELECT b FROM u", want: "SELECT a FROM t EXCEPT DISTINCT SELECT b FROM u"},
		{name: "ALL kept to clickhouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT a FROM t INTERSECT ALL SELECT b FROM u", want: "SELECT a FROM t INTERSECT ALL SELECT b FROM u"},
		{name: "clickhouse bare intersect and except are ALL", from: dClickHouse, to: dPostgres,
			sql:  "SELECT a FROM t INTERSECT SELECT b FROM u EXCEPT SELECT c FROM v",
			want: "SELECT a FROM t INTERSECT ALL SELECT b FROM u EXCEPT ALL SELECT c FROM v"},
		{name: "clickhouse bare intersect to mysql", from: dClickHouse, to: dMySQL,
			sql: "SELECT a FROM t INTERSECT SELECT b FROM u", want: "SELECT a FROM t INTERSECT ALL SELECT b FROM u"},
		{name: "clickhouse bare except to oracle", from: dClickHouse, to: dOracle,
			sql: "SELECT a FROM t EXCEPT SELECT b FROM u", want: "SELECT a FROM t EXCEPT ALL SELECT b FROM u"},
		{name: "clickhouse intersect distinct kept", from: dClickHouse, to: dMariaDB,
			sql: "SELECT a FROM t INTERSECT DISTINCT SELECT b FROM u", want: "SELECT a FROM t INTERSECT DISTINCT SELECT b FROM u"},
		{name: "clickhouse bare intersect refused for sqlserver", from: dClickHouse, to: dSQLServer,
			sql: "SELECT a FROM t INTERSECT SELECT b FROM u", refusal: "INTERSECT without DISTINCT keeps duplicate rows"},
		{name: "clickhouse bare except refused for snowflake", from: dClickHouse, to: dSnowflake,
			sql: "SELECT a FROM t EXCEPT SELECT b FROM u", refusal: "EXCEPT without DISTINCT keeps duplicate rows"},
		{name: "clickhouse intersect distinct to sqlite", from: dClickHouse, to: dSQLite,
			sql: "SELECT a FROM t INTERSECT DISTINCT SELECT b FROM u", want: "SELECT a FROM t INTERSECT SELECT b FROM u"},
		{name: "operand ORDER BY dropped for sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "(SELECT a FROM t ORDER BY a) UNION ALL SELECT a FROM u",
			want: "(SELECT a FROM t) UNION ALL SELECT a FROM u"},
		{name: "operand ORDER BY dropped for oracle", from: dPostgres, to: dOracle,
			sql:  "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a)",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u)"},
		{name: "operand with fetch kept for oracle", from: dPostgres, to: dOracle,
			sql:  "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1)",
			want: "SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a FETCH FIRST 1 ROW ONLY)"},
		{name: "operand with limit to sqlite", from: dPostgres, to: dSQLite,
			sql:  "(SELECT a FROM t ORDER BY a LIMIT 1) UNION ALL SELECT a FROM u",
			want: "SELECT * FROM (SELECT a FROM t ORDER BY a NULLS LAST LIMIT 1) operand UNION ALL SELECT a FROM u"},
		{name: "grouped set operation to sqlite", from: dPostgres, to: dSQLite,
			sql:  "SELECT a FROM t UNION SELECT a FROM u INTERSECT SELECT a FROM v",
			want: "SELECT a FROM t UNION SELECT * FROM (SELECT a FROM u INTERSECT SELECT a FROM v) operand"},
		{name: "operand without own clauses kept for sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t UNION (SELECT a FROM u INTERSECT SELECT a FROM v)",
			want: "SELECT a FROM t UNION (SELECT a FROM u INTERSECT SELECT a FROM v)"},
	})
}

// SQL Server rejects a sort key repeated in a statement ORDER BY (Msg 169:
// "A column has been specified more than once in the order by list"), also
// when the repeat is spelled differently (t.a, a position or an alias). Only
// the first occurrence of a key affects the order in every engine, so later
// repeats are dropped from every ORDER BY for SQL Server (#1050).
func TestTranspileSQLServerRepeatedSortKey(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "repeated column", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t ORDER BY a, a", want: "SELECT a FROM t ORDER BY a"},
		{name: "repeat spelled differently", from: dMySQL, to: dSQLServer,
			sql: "SELECT a, b FROM t ORDER BY a, b DESC, t.a DESC, A, 1", want: "SELECT a, b FROM t ORDER BY a, b DESC"},
		{name: "alias and its expression", from: dMySQL, to: dSQLServer,
			sql: "SELECT a AS x FROM t ORDER BY x, a", want: "SELECT a AS x FROM t ORDER BY x"},
		{name: "repeated expression", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t ORDER BY a + 1, a + 1 DESC", want: "SELECT a FROM t ORDER BY a + 1"},
		{name: "repeat with NULL ordering", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t ORDER BY a, a DESC",
			want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		// The CASE key placed before a equals the one the query wrote first.
		{name: "written CASE key equal to the generated one", from: dPostgres, to: dSQLServer,
			sql:  "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a",
			want: "SELECT a FROM t ORDER BY CASE WHEN CASE WHEN a IS NULL THEN 1 ELSE 0 END IS NULL THEN 1 ELSE 0 END, CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{name: "window", from: dMySQL, to: dSQLServer,
			sql:  "SELECT ROW_NUMBER() OVER (PARTITION BY g ORDER BY a, a DESC) FROM t",
			want: "SELECT ROW_NUMBER() OVER (PARTITION BY g ORDER BY a) FROM t"},
		{name: "WITHIN GROUP", from: dOracle, to: dSQLServer,
			sql:  "SELECT STRING_AGG(a, ',') WITHIN GROUP (ORDER BY b, b) FROM t",
			want: "SELECT STRING_AGG(a, ',') WITHIN GROUP (ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t"},
		{name: "set operation", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t UNION SELECT a FROM u ORDER BY a, 1", want: "SELECT a FROM t UNION SELECT a FROM u ORDER BY a"},
		{name: "different columns kept", from: dMySQL, to: dSQLServer,
			sql: "SELECT a FROM t JOIN u ON t.id = u.id ORDER BY t.a, u.a", want: "SELECT a FROM t INNER JOIN u ON t.id = u.id ORDER BY t.a, u.a"},
		{name: "case-sensitive source keeps both", from: dClickHouse, to: dSQLServer,
			sql: "SELECT a, A FROM t ORDER BY a DESC, A DESC", want: "SELECT a, A FROM t ORDER BY a DESC, A DESC"},
		{name: "other targets unchanged", from: dMySQL, to: dPostgres,
			sql: "SELECT a FROM t ORDER BY a, a", want: "SELECT a FROM t ORDER BY a NULLS FIRST, a NULLS FIRST"},
	})
}
