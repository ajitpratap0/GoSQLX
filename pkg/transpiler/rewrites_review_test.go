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

import "testing"

// TestRewriteFailClosed pins the rewrite-owned constructs that have no valid
// spelling in the target: they return an error instead of wrong SQL.
func TestRewriteFailClosed(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		// MySQL || is OR; T-SQL has OR only between predicates in a condition.
		{name: "pipes-or value to sqlserver", from: mysql, to: sqlserver, in: "SELECT a || b FROM t", wantErr: "MySQL ||"},
		{name: "pipes-or non-predicate operands to sqlserver", from: mysql, to: sqlserver, in: "SELECT 1 FROM t WHERE a || b", wantErr: "not comparisons"},
		{name: "pipes-or in order by to sqlserver", from: mysql, to: sqlserver, in: "SELECT 1 FROM t ORDER BY a = 1 || b = 2", wantErr: "MySQL ||"},
		{name: "pipes-or predicates in WHERE to sqlserver", from: mysql, to: sqlserver,
			in: "SELECT a FROM t WHERE a = 1 || b = 2", want: "SELECT a FROM t WHERE a = 1 OR b = 2"},
		{name: "pipes-or predicates in JOIN ON to sqlserver", from: mysql, to: sqlserver,
			in: "SELECT 1 FROM t JOIN u ON t.a = u.a || t.b = u.b", want: "SELECT 1 FROM t INNER JOIN u ON t.a = u.a OR t.b = u.b"},
		{name: "pipes-or value to postgres is still OR", from: mysql, to: postgres,
			in: "SELECT a || b FROM t", want: "SELECT a OR b FROM t"},

		// || on arrays and JSON appends or merges; + and CONCAT() cannot.
		{name: "array concat to sqlserver", from: postgres, to: sqlserver, in: "SELECT ARRAY[1] || ARRAY[2]", wantErr: "array or JSON"},
		{name: "array concat to mysql", from: postgres, to: mysql, in: "SELECT ARRAY[1] || ARRAY[2]", wantErr: "array or JSON"},
		{name: "jsonb concat to mysql", from: postgres, to: mysql, in: `SELECT j || '{"a":1}'::jsonb FROM t`, wantErr: "array or JSON"},
		{name: "jsonb concat to sqlserver", from: postgres, to: sqlserver, in: `SELECT j || '{"a":1}'::jsonb FROM t`, wantErr: "array or JSON"},
		{name: "text concat still works", from: postgres, to: mysql, in: "SELECT a || 'x'::text FROM t", want: "SELECT CONCAT(a, CAST('x' AS CHAR)) FROM t"},

		// Quantified ILIKE has no LIKE counterpart.
		{name: "ilike any to mysql", from: postgres, to: mysql, in: "SELECT 1 FROM t WHERE b ILIKE ANY (SELECT x FROM y)", wantErr: "ILIKE ANY"},
		{name: "ilike all to sqlserver", from: postgres, to: sqlserver, in: "SELECT 1 FROM t WHERE b ILIKE ALL (SELECT x FROM y)", wantErr: "ILIKE ALL"},
		{name: "ilike any to postgres untouched", from: postgres, to: postgres, in: "SELECT 1 FROM t WHERE b ILIKE ANY (SELECT x FROM y)",
			want: "SELECT 1 FROM t WHERE b ILIKE ANY (SELECT x FROM y)"},

		// The parser reads IN (VALUES (1)) as a call of the function VALUES.
		{name: "values in IN to oracle", from: postgres, to: oracle, in: "SELECT * FROM t WHERE a IN (VALUES (1))", wantErr: "VALUES list inside IN"},
		{name: "values in IN to sqlserver", from: postgres, to: sqlserver, in: "SELECT * FROM t WHERE a IN (VALUES (1))", wantErr: "VALUES list inside IN"},
		{name: "values function from mariadb kept", from: mariadb, to: mysql,
			in:   "INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = VALUES(a)",
			want: "INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = VALUES(a)"},
	})
}

// TestPortableFunctions_GetdateNotMappedToNow: GETDATE() from a source other
// than SQL Server is a user function, so the portable rule no longer maps it
// to NOW(); the fail-closed current-time rule owns SQL Server GETDATE().
func TestPortableFunctions_GetdateNotMappedToNow(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "getdate from postgres kept", from: postgres, to: mysql, in: "SELECT GETDATE()", want: "SELECT GETDATE()"},
		{name: "getdate from sqlserver to mysql", from: sqlserver, to: mysql, in: "SELECT GETDATE()", want: "SELECT CURRENT_TIMESTAMP"},
		{name: "now to mysql kept", from: postgres, to: mysql, in: "SELECT NOW()", want: "SELECT NOW()"},
	})
}

// TestPGDistanceOperatorFailsClosed: PostgreSQL <=> (pgvector cosine distance)
// reads as NULL-safe equality in MySQL, MariaDB and ClickHouse, so it is
// refused for every other target instead of being carried over.
func TestPGDistanceOperatorFailsClosed(t *testing.T) {
	const q = "SELECT id FROM docs ORDER BY embedding <=> '[0.1]' LIMIT 5"
	runRewriteCases(t, []rewriteCase{
		{name: "pg <=> to clickhouse", from: postgres, to: clickhouse, in: q, wantErr: "distance operator <=>"},
		{name: "pg <=> to mysql", from: postgres, to: mysql, in: q, wantErr: "distance operator <=>"},
		{name: "pg <=> to postgres kept", from: postgres, to: postgres, in: q, want: q},
		{name: "mysql <=> to mariadb kept", from: mysql, to: mariadb,
			in: "SELECT a FROM t WHERE a <=> NULL", want: "SELECT a FROM t WHERE a <=> NULL"},
	})
}

// TestOracleTableAliasNeverAS: Oracle rejects AS before a table alias, so an
// alias that would otherwise read as a PIVOT/UNPIVOT/QUALIFY clause is written
// as its delimited upper-case spelling (the same name in Oracle) instead.
func TestOracleTableAliasNeverAS(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "pivot alias to oracle", from: snowflake, to: oracle,
			in: "SELECT pivot.a FROM t AS pivot", want: `SELECT pivot.a FROM t "PIVOT"`},
		{name: "plain alias to oracle", from: snowflake, to: oracle,
			in: "SELECT x.a FROM t AS x", want: "SELECT x.a FROM t x"},
		{name: "pivot alias to snowflake keeps AS", from: postgres, to: snowflake,
			in: "SELECT pivot.a FROM t AS pivot", want: "SELECT pivot.a FROM t AS pivot"},
		{name: "derived table alias to oracle", from: postgres, to: oracle,
			in: "SELECT s.a FROM (SELECT a FROM t) AS s", want: "SELECT s.a FROM (SELECT a FROM t) s"},
		{name: "join alias named unpivot to oracle", from: snowflake, to: oracle,
			in: "SELECT * FROM t AS x JOIN u AS unpivot ON x.a = unpivot.a", want: `SELECT * FROM t x INNER JOIN u "UNPIVOT" ON x.a = unpivot.a`},
		// The alias after a PIVOT, UNPIVOT or MATCH_RECOGNIZE clause.
		{name: "pivot clause alias oracle to oracle", from: oracle, to: oracle,
			in: "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p", want: "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p"},
		{name: "unpivot clause alias named pivot", from: snowflake, to: oracle,
			in: "SELECT * FROM t UNPIVOT (v FOR k IN (a, b)) AS pivot", want: `SELECT * FROM t UNPIVOT (v FOR k IN (a, b)) "PIVOT"`},
		{name: "match_recognize alias oracle to oracle", from: oracle, to: oracle,
			in:   "SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS fb PATTERN (x+) DEFINE x AS b > 0) mr",
			want: "SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS fb PATTERN (x+) DEFINE x AS b > 0) mr"},
		{name: "pivot clause alias to snowflake keeps AS", from: snowflake, to: snowflake,
			in: "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p", want: "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) AS p"},
	})
}

// TestSelectWithoutFromToOracle: Oracle requires a FROM clause (before 23ai),
// so every SELECT without one gets FROM DUAL in the AST: top level, set
// operation branches and every kind of subquery. Oracle SQL itself, and
// other targets, are left as written.
func TestSelectWithoutFromToOracle(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "top level", from: postgres, to: oracle, in: "SELECT 1", want: "SELECT 1 FROM DUAL"},
		{name: "where without from", from: mysql, to: oracle, in: "SELECT 1 AS a WHERE 1 = 1", want: "SELECT 1 AS a FROM DUAL WHERE 1 = 1"},
		{name: "set operation branches", from: postgres, to: oracle,
			in: "SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 ORDER BY 1", want: "SELECT 1 FROM DUAL UNION ALL SELECT 2 FROM DUAL UNION ALL SELECT 3 FROM DUAL ORDER BY 1"},
		{name: "mixed set operation", from: sqlserver, to: oracle, in: "SELECT a FROM t UNION SELECT 3", want: "SELECT a FROM t UNION SELECT 3 FROM DUAL"},
		{name: "parenthesized branches", from: mysql, to: oracle, in: "(SELECT 1) UNION (SELECT 2)", want: "(SELECT 1 FROM DUAL) UNION (SELECT 2 FROM DUAL)"},
		{name: "in subquery", from: postgres, to: oracle, in: "SELECT a FROM t WHERE a IN (SELECT 1)", want: "SELECT a FROM t WHERE a IN (SELECT 1 FROM DUAL)"},
		{name: "scalar subquery", from: postgres, to: oracle, in: "SELECT (SELECT 2) AS x FROM t", want: "SELECT (SELECT 2 FROM DUAL) AS x FROM t"},
		{name: "exists in case", from: postgres, to: oracle,
			in: "SELECT CASE WHEN EXISTS (SELECT 1) THEN 1 ELSE 0 END", want: "SELECT CASE WHEN EXISTS (SELECT 1 FROM DUAL) THEN 1 ELSE 0 END FROM DUAL"},
		{name: "derived table", from: postgres, to: oracle, in: "SELECT * FROM (SELECT 1 AS a) s", want: "SELECT * FROM (SELECT 1 AS a FROM DUAL) s"},
		{name: "cte with set operation", from: postgres, to: oracle,
			in: "WITH c AS (SELECT 1 AS a UNION ALL SELECT 2) SELECT a FROM c", want: "WITH c AS (SELECT 1 AS a FROM DUAL UNION ALL SELECT 2 FROM DUAL) SELECT a FROM c"},
		{name: "insert select", from: postgres, to: oracle, in: "INSERT INTO t (a, b) SELECT 1, 2", want: "INSERT INTO t (a, b) SELECT 1, 2 FROM DUAL"},
		{name: "update subqueries", from: postgres, to: oracle,
			in: "UPDATE t SET a = (SELECT 1) WHERE b = (SELECT 2)", want: "UPDATE t SET a = (SELECT 1 FROM DUAL) WHERE b = (SELECT 2 FROM DUAL)"},
		{name: "limit becomes fetch after dual", from: postgres, to: oracle, in: "SELECT 1 LIMIT 1", want: "SELECT 1 FROM DUAL FETCH FIRST 1 ROW ONLY"},
		{name: "existing from untouched", from: postgres, to: oracle, in: "SELECT COUNT(*) FROM t", want: "SELECT COUNT(*) FROM t"},
		{name: "mysql dual kept", from: mysql, to: oracle, in: "SELECT 1 FROM DUAL", want: "SELECT 1 FROM DUAL"},
		{name: "oracle source untouched", from: oracle, to: oracle, in: "SELECT 1", want: "SELECT 1"},
		{name: "other target untouched", from: postgres, to: mysql, in: "SELECT 1 UNION SELECT 2", want: "SELECT 1 UNION SELECT 2"},
	})
}

// TestAlterSystemNeverCrossesDialects: ALTER SYSTEM is kept as written and is
// engine-specific, so it is refused for every other target.
func TestAlterSystemNeverCrossesDialects(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "oracle alter system to postgres", from: oracle, to: postgres,
			in: "ALTER SYSTEM SET open_cursors = 500 SCOPE = BOTH", wantErr: "ALTER SYSTEM is not supported in postgresql"},
		{name: "oracle kill session to postgres", from: oracle, to: postgres,
			in: "ALTER SYSTEM KILL SESSION '123,4567' IMMEDIATE", wantErr: "ALTER SYSTEM"},
		{name: "oracle alter system kept", from: oracle, to: oracle,
			in: "ALTER SYSTEM SET open_cursors = 500 SCOPE = BOTH", want: "ALTER SYSTEM SET open_cursors = 500 SCOPE = BOTH"},
	})
}
