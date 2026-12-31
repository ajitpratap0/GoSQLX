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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Each rewrite was compared with the source engine on PostgreSQL 17, MySQL
// 8.4, MariaDB 11, SQLite and ClickHouse 26 where both sides are one of them.
func TestTranspileFunctionMeaning(t *testing.T) {
	const redshift = keywords.DialectRedshift
	runGapCases(t, []gapCase{
		{name: "sample aggregates to MySQL", from: dPostgres, to: dMySQL,
			sql:  "SELECT STDDEV(a), VARIANCE(a) OVER (PARTITION BY b) FROM t",
			want: "SELECT STDDEV_SAMP(a), VAR_SAMP(a) OVER (PARTITION BY b) FROM t"},
		{name: "sample aggregates to ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT VARIANCE(a) FROM t", want: "SELECT VAR_SAMP(a) FROM t"},
		{name: "sample aggregate of distinct values", from: dPostgres, to: dMySQL,
			sql: "SELECT STDDEV(DISTINCT a) FROM t", refusal: "STDDEV(DISTINCT)"},
		{name: "sample aggregates stay", from: dPostgres, to: dSnowflake,
			sql: "SELECT STDDEV(a) FROM t", want: "SELECT STDDEV(a) FROM t"},

		{name: "LOG base 10 to e", from: dPostgres, to: dMySQL, sql: "SELECT LOG(a), LOG(2, a) FROM t", want: "SELECT LOG10(a), LOG(2, a) FROM t"},
		{name: "LOG base 10 to SQL Server", from: redshift, to: dSQLServer, sql: "SELECT LOG(a) FROM t", want: "SELECT LOG10(a) FROM t"},
		{name: "LOG base 10 to Oracle", from: dSQLite, to: dOracle, sql: "SELECT LOG(a) FROM t", want: "SELECT LOG(10, a) FROM t"},
		{name: "LOG base e to 10", from: dMySQL, to: dPostgres, sql: "SELECT LOG(a) FROM t", want: "SELECT LN(a) FROM t"},
		{name: "LOG with the base last", from: dBigQuery, to: dMySQL, sql: "SELECT LOG(a, 10) FROM t", want: "SELECT LOG(10, a) FROM t"},
		{name: "LOG with a base to SQL Server", from: dSnowflake, to: dSQLServer, sql: "SELECT LOG(3, a) FROM t", want: "SELECT LOG(a, 3) FROM t"},
		{name: "LOG with a base to ClickHouse", from: dMySQL, to: dClickHouse, sql: "SELECT LOG(2, a) FROM t", want: "SELECT (LN(a) / LN(2)) FROM t"},

		{name: "CONCAT to an engine where NULL wins", from: dPostgres, to: dMySQL,
			sql: "SELECT CONCAT(a, '-', b) FROM t", want: "SELECT CONCAT(COALESCE(a, ''), '-', COALESCE(b, '')) FROM t"},
		{name: "CONCAT to Snowflake", from: dSQLServer, to: dSnowflake,
			sql: "SELECT CONCAT(a, '-') FROM t", want: "SELECT CONCAT(COALESCE(CAST(a AS VARCHAR(30)), ''), '-') FROM t"},
		{name: "CONCAT to an engine that skips NULL", from: dMySQL, to: dPostgres,
			sql: "SELECT CONCAT(a, '-', b), CONCAT(a, b + 1) FROM t", want: "SELECT (a || '-' || b), (CAST(a AS TEXT) || (b + 1)) FROM t"},
		{name: "CONCAT to SQL Server", from: dMySQL, to: dSQLServer,
			sql: "SELECT CONCAT(a, '-', b) FROM t", want: "SELECT (CAST(a AS NVARCHAR(MAX)) + '-' + CAST(b AS NVARCHAR(MAX))) FROM t"},
		{name: "CONCAT to Oracle", from: dMySQL, to: dOracle,
			sql: "SELECT CONCAT(a, '-', b) FROM t", want: "SELECT CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE (a || '-' || b) END FROM t"},
		{name: "CONCAT to Oracle, not repeatable", from: dMySQL, to: dOracle, sql: "SELECT CONCAT(f(a), '-') FROM t", refusal: "CONCAT() of arguments that may be NULL"},
		{name: "CONCAT without a NULL", from: dMySQL, to: dPostgres, sql: "SELECT CONCAT('a', 1)", want: "SELECT CONCAT('a', 1)"},
		{name: "SQL Server's + is not CONCAT", from: dSQLServer, to: dMySQL, sql: "SELECT 'x' + a FROM t", want: "SELECT CONCAT('x', a) FROM t"},
		{name: "CONCAT_WS to ClickHouse", from: dPostgres, to: dClickHouse, sql: "SELECT CONCAT_WS(',', a, b) FROM t", refusal: "CONCAT_WS() of values that may be NULL"},
		{name: "CONCAT_WS from Snowflake", from: dSnowflake, to: dMySQL, sql: "SELECT CONCAT_WS(',', a, b) FROM t", refusal: "CONCAT_WS() of values that may be NULL"},

		{name: "SUBSTR from the end, MySQL", from: dMySQL, to: dPostgres,
			sql:  "SELECT SUBSTR(a, -2), SUBSTRING(a, -1), SUBSTRING(a FROM -3 FOR 2) FROM t",
			want: "SELECT CASE WHEN LENGTH(a) < 2 THEN '' ELSE RIGHT(a, 2) END, RIGHT(a, 1), CASE WHEN LENGTH(a) < 3 THEN '' ELSE SUBSTRING(RIGHT(a, 3), 1, 2) END FROM t"},
		{name: "SUBSTR from the end, Oracle", from: dOracle, to: dPostgres,
			sql: "SELECT SUBSTR(a, -2) FROM t", want: "SELECT CASE WHEN LENGTH(a) < 2 THEN NULL ELSE RIGHT(a, 2) END FROM t"},
		{name: "SUBSTR from the end, SQLite", from: dSQLite, to: dPostgres,
			sql: "SELECT SUBSTR(a, -2), SUBSTR(a, -3, 2) FROM t", want: "SELECT RIGHT(a, 2), SUBSTR(a, LENGTH(a) - 2, 2) FROM t"},
		{name: "SUBSTR from the end, not repeatable", from: dMySQL, to: dPostgres, sql: "SELECT SUBSTR(f(a), -2) FROM t", refusal: "SUBSTR with start -2"},
		{name: "SUBSTR before the start", from: dPostgres, to: dMySQL,
			sql:  "SELECT SUBSTR(a, 0, 3), SUBSTR(a, -1), SUBSTR(a, -5, 2), SUBSTR(a, 0, n) FROM t",
			want: "SELECT SUBSTR(a, 1, 2), SUBSTR(a, 1), SUBSTR(a, 1, 0), SUBSTR(a, 1, n - 1) FROM t"},
		{name: "SUBSTR from 0 in Oracle", from: dOracle, to: dMySQL, sql: "SELECT SUBSTR(a, 0, 3) FROM t", want: "SELECT SUBSTR(a, 1, 3) FROM t"},
		{name: "SUBSTR from 0 in MySQL", from: dMySQL, to: dPostgres, sql: "SELECT SUBSTR(a, 0, 3) FROM t", refusal: "SUBSTR with start 0"},
		{name: "SUBSTR with a column start", from: dMySQL, to: dPostgres, sql: "SELECT SUBSTR(a, n) FROM t", want: "SELECT SUBSTR(a, CASE WHEN n = 0 THEN LENGTH(a) + 1 WHEN n < -LENGTH(a) THEN LENGTH(a) + 1 WHEN n < 0 THEN LENGTH(a) + n + 1 ELSE n END) FROM t"},

		{name: "LIKE gets its escape", from: dPostgres, to: dSQLite,
			sql: `SELECT a FROM t WHERE a LIKE '%\_%' AND b NOT LIKE 'x%'`, want: `SELECT a FROM t WHERE a LIKE '%\_%' ESCAPE '\' AND b NOT LIKE 'x%'`},
		{name: "NOT LIKE gets its escape", from: dMySQL, to: dOracle,
			sql: `SELECT a FROM t WHERE a NOT LIKE '50\\%'`, want: `SELECT a FROM t WHERE a NOT LIKE '50\%' ESCAPE '\'`},
		{name: "LIKE backslash as text", from: dSQLite, to: dPostgres,
			sql: `SELECT a FROM t WHERE a LIKE 'c:\x%'`, want: `SELECT a FROM t WHERE a LIKE 'c:\\x%'`},
		{name: "LIKE with ESCAPE stays", from: dSQLite, to: dPostgres,
			sql: `SELECT a FROM t WHERE a LIKE 'c\_%' ESCAPE '\'`, want: `SELECT a FROM t WHERE a LIKE 'c\_%' ESCAPE '\'`},

		{name: "TRUNC of a possible date", from: dOracle, to: dSQLite, sql: "SELECT TRUNC(a) FROM t", refusal: "TRUNC(x) of a value that may be a date"},
		{name: "TRUNC of a number", from: dOracle, to: dSQLite, sql: "SELECT TRUNC(a * 1.5) FROM t", want: "SELECT TRUNC(a * 1.5) FROM t"},
		{name: "boolean aggregates to ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT BOOL_AND(a), BOOL_OR(a) FROM t", want: "SELECT BOOL_AND(a), BOOL_OR(a) FROM t"},
	})
}
