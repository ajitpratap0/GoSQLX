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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

const (
	mysql      = keywords.DialectMySQL
	mariadb    = keywords.DialectMariaDB
	postgres   = keywords.DialectPostgreSQL
	sqlite     = keywords.DialectSQLite
	sqlserver  = keywords.DialectSQLServer
	oracle     = keywords.DialectOracle
	snowflake  = keywords.DialectSnowflake
	clickhouse = keywords.DialectClickHouse
	generic    = keywords.DialectGeneric
)

type rewriteCase struct {
	name     string
	from, to keywords.SQLDialect
	in       string
	want     string // exact output; "" with wantErr set when an error is expected
	wantErr  string // substring of the expected error
}

func runRewriteCases(t *testing.T, cases []rewriteCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := transpiler.Transpile(tc.in, tc.from, tc.to)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Transpile(%q) = %q, %v; want error containing %q", tc.in, got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Transpile(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("Transpile(%q, %s -> %s)\n got: %s\nwant: %s", tc.in, tc.from, tc.to, got, tc.want)
			}
		})
	}
}

func TestRewrites_MariaDBIsMySQLFamily(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "auto_increment to postgres", from: mariadb, to: postgres,
			in: "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)", want: "CREATE TABLE t (id SERIAL PRIMARY KEY)"},
		{name: "tinyint(1) to postgres", from: mariadb, to: postgres,
			in: "CREATE TABLE t (f TINYINT(1))", want: "CREATE TABLE t (f BOOLEAN)"},
		{name: "same rules as mysql", from: mysql, to: postgres,
			in: "CREATE TABLE t (id BIGINT AUTO_INCREMENT PRIMARY KEY)", want: "CREATE TABLE t (id BIGSERIAL PRIMARY KEY)"},
		{name: "postgres serial to mariadb", from: postgres, to: mariadb,
			in: "CREATE TABLE t (id SERIAL PRIMARY KEY)", want: "CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT)"},
		{name: "postgres ilike to mariadb", from: postgres, to: mariadb,
			in: "SELECT 1 FROM t WHERE a ILIKE 'x'", want: "SELECT 1 FROM t WHERE LOWER(a) LIKE LOWER('x')"},
	})
}

func TestRewrites_ILike(t *testing.T) {
	want := "SELECT * FROM t WHERE LOWER(url) LIKE LOWER('%p%')"
	var cases []rewriteCase
	for _, from := range []keywords.SQLDialect{clickhouse, snowflake, postgres} {
		for _, to := range []keywords.SQLDialect{mysql, mariadb, sqlserver, oracle, sqlite} {
			cases = append(cases, rewriteCase{
				name: string(from) + " to " + string(to), from: from, to: to,
				in: "SELECT * FROM t WHERE url ILIKE '%p%'", want: want,
			})
		}
	}
	cases = append(cases,
		rewriteCase{name: "negated", from: snowflake, to: mysql,
			in: "SELECT 1 FROM t WHERE a NOT ILIKE 'x'", want: "SELECT 1 FROM t WHERE LOWER(a) NOT LIKE LOWER('x')"},
		rewriteCase{name: "kept for postgres", from: clickhouse, to: postgres,
			in: "SELECT * FROM t WHERE url ILIKE '%p%'", want: "SELECT * FROM t WHERE url ILIKE '%p%'"},
		rewriteCase{name: "inside join condition", from: postgres, to: mysql,
			in:   "SELECT 1 FROM a JOIN b ON a.n ILIKE b.n",
			want: "SELECT 1 FROM a INNER JOIN b ON LOWER(a.n) LIKE LOWER(b.n)"},
	)
	runRewriteCases(t, cases)
}

func TestRewrites_StartTransaction(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "sqlserver", from: generic, to: sqlserver, in: "START TRANSACTION", want: "BEGIN TRANSACTION"},
		{name: "sqlite", from: mysql, to: sqlite, in: "START TRANSACTION", want: "BEGIN TRANSACTION"},
		{name: "kept for mysql", from: postgres, to: mysql, in: "START TRANSACTION", want: "START TRANSACTION"},
		{name: "modifiers refused", from: mysql, to: sqlserver, in: "START TRANSACTION READ ONLY", wantErr: "START TRANSACTION modifiers"},
	})
}

func TestRewrites_FetchFirstToLimit(t *testing.T) {
	var cases []rewriteCase
	for _, to := range []keywords.SQLDialect{mysql, mariadb, sqlite} {
		n := string(to)
		cases = append(cases,
			rewriteCase{name: "fetch first " + n, from: generic, to: to,
				in: "SELECT a FROM t ORDER BY a FETCH FIRST 5 ROWS ONLY", want: "SELECT a FROM t ORDER BY a LIMIT 5"},
			rewriteCase{name: "offset fetch " + n, from: generic, to: to,
				in:   "SELECT a FROM t ORDER BY a OFFSET 2 ROWS FETCH NEXT 5 ROWS ONLY",
				want: "SELECT a FROM t ORDER BY a LIMIT 5 OFFSET 2"},
			rewriteCase{name: "percent refused " + n, from: generic, to: to,
				in: "SELECT a FROM t ORDER BY a OFFSET 2 ROWS FETCH FIRST 5 PERCENT ROWS ONLY", wantErr: "PERCENT"},
		)
	}
	cases = append(cases,
		rewriteCase{name: "offset only mysql", from: postgres, to: mysql,
			in: "SELECT a FROM t ORDER BY a OFFSET 5", want: "SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT 18446744073709551615 OFFSET 5"},
		rewriteCase{name: "offset only sqlite", from: postgres, to: sqlite,
			in: "SELECT a FROM t ORDER BY a OFFSET 5", want: "SELECT a FROM t ORDER BY a NULLS LAST LIMIT -1 OFFSET 5"},
		rewriteCase{name: "fetch kept for postgres", from: oracle, to: postgres,
			in: "SELECT a FROM t ORDER BY a FETCH FIRST 5 ROWS ONLY", want: "SELECT a FROM t ORDER BY a FETCH FIRST 5 ROWS ONLY"},
	)
	runRewriteCases(t, cases)
}

func TestRewrites_ConcatToSQLServer(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "columns are cast", from: postgres, to: sqlserver,
			in:   "SELECT first || ' ' || last FROM t",
			want: "SELECT CAST(first AS NVARCHAR(MAX)) + ' ' + CAST(last AS NVARCHAR(MAX)) FROM t"},
		{name: "literals only", from: sqlite, to: sqlserver,
			in: "SELECT 'a' || 'b'", want: "SELECT 'a' + 'b'"},
		{name: "arithmetic operand keeps its grouping", from: snowflake, to: sqlserver,
			in:   "SELECT 'n=' || a + 1 FROM t",
			want: "SELECT 'n=' + CAST(a + 1 AS NVARCHAR(MAX)) FROM t"},
		{name: "clickhouse", from: clickhouse, to: sqlserver,
			in: "SELECT 'x' || b FROM t", want: "SELECT 'x' + CAST(b AS NVARCHAR(MAX)) FROM t"},
		{name: "oracle keeps ||", from: sqlite, to: oracle,
			in: "SELECT a || b FROM t", want: "SELECT a || b FROM t"},
	})
}

func TestRewrites_SQLServerTargetConstructs(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "date literal", from: generic, to: sqlserver,
			in: "SELECT DATE '2024-01-02'", want: "SELECT CAST('2024-01-02' AS DATE)"},
		{name: "timestamp literal", from: postgres, to: sqlserver,
			in: "SELECT TIMESTAMP '2024-01-02 03:04:05'", want: "SELECT CAST('2024-01-02 03:04:05' AS DATETIME2)"},
		{name: "extract", from: postgres, to: sqlserver,
			in: "SELECT EXTRACT(YEAR FROM d) FROM t", want: "SELECT DATEPART(year, d) FROM t"},
		{name: "extract epoch refused", from: postgres, to: sqlserver,
			in: "SELECT EXTRACT(EPOCH FROM d) FROM t", wantErr: "EXTRACT(EPOCH"},
		{name: "substring from for", from: postgres, to: sqlserver,
			in: "SELECT SUBSTRING(s FROM 2 FOR 3) FROM t", want: "SELECT SUBSTRING(s, 2, 3) FROM t"},
		{name: "substring for only", from: postgres, to: sqlserver,
			in: "SELECT SUBSTRING(s FOR 3) FROM t", want: "SELECT SUBSTRING(s, 1, 3) FROM t"},
		{name: "substring comma form", from: mysql, to: sqlserver,
			in: "SELECT SUBSTRING(s, 2) FROM t", want: "SELECT SUBSTRING(s, 2, 2147483647) FROM t"},
		{name: "substring three arguments kept", from: mysql, to: sqlserver,
			in: "SELECT SUBSTRING(s, 2, 3) FROM t", want: "SELECT SUBSTRING(s, 2, 3) FROM t"},
		{name: "substring from", from: postgres, to: sqlserver,
			in: "SELECT SUBSTRING(s FROM 2) FROM t", want: "SELECT SUBSTRING(s, 2, 2147483647) FROM t"},
		{name: "boolean value", from: postgres, to: sqlserver,
			in: "SELECT TRUE, FALSE FROM t WHERE flag = TRUE", want: "SELECT 1, 0 FROM t WHERE flag = 1"},
		{name: "boolean predicate", from: postgres, to: sqlserver,
			in: "SELECT 1 FROM t WHERE TRUE AND a = 1", want: "SELECT 1 FROM t WHERE 1 = 1 AND a = 1"},
		{name: "boolean oracle", from: postgres, to: oracle,
			in: "SELECT 1 FROM t WHERE flag = FALSE", want: "SELECT 1 FROM t WHERE flag = 0"},
		{name: "is true refused", from: postgres, to: sqlserver,
			in: "SELECT 1 FROM t WHERE flag IS TRUE", wantErr: "IS [NOT] TRUE"},
		{name: "current_date", from: postgres, to: sqlserver,
			in: "SELECT CURRENT_DATE", want: "SELECT CAST(GETDATE() AS DATE)"},
		{name: "interval add", from: postgres, to: sqlserver,
			in: "SELECT d + INTERVAL '1 day' FROM t", want: "SELECT DATEADD(day, 1, d) FROM t"},
		{name: "interval subtract", from: postgres, to: sqlserver,
			in: "SELECT d - INTERVAL '2 months' FROM t", want: "SELECT DATEADD(month, -2, d) FROM t"},
		{name: "compound interval refused", from: postgres, to: sqlserver,
			in: "SELECT d + INTERVAL '1 year 2 months' FROM t", wantErr: "only one unit"},
		{name: "date_add", from: mysql, to: sqlserver,
			in:   "SELECT DATE_ADD(d, INTERVAL 1 HOUR), DATE_SUB(d, INTERVAL 2 WEEK) FROM t",
			want: "SELECT DATEADD(hour, 1, d), DATEADD(week, -2, d) FROM t"},
		{name: "bare interval refused", from: postgres, to: sqlserver,
			in: "SELECT INTERVAL '1 day'", wantErr: "INTERVAL outside"},
	})
}

func TestRewrites_TypedLiteralsToSQLite(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "date", from: postgres, to: sqlite, in: "SELECT DATE '2024-01-02'", want: "SELECT DATE('2024-01-02')"},
		{name: "timestamp", from: postgres, to: sqlite,
			in: "SELECT TIMESTAMP '2024-01-02 03:04:05'", want: "SELECT DATETIME('2024-01-02 03:04:05')"},
		{name: "kept for mysql", from: postgres, to: mysql, in: "SELECT DATE '2024-01-02'", want: "SELECT DATE '2024-01-02'"},
	})
}

func TestRewrites_ValuesRowForMySQL(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "bare values", from: generic, to: mysql, in: "VALUES (1, 2), (3, 4)", want: "VALUES ROW(1, 2), ROW(3, 4)"},
		{name: "derived table", from: postgres, to: mysql,
			in:   "SELECT * FROM (VALUES (1, 2)) AS v(a, b)",
			want: "SELECT * FROM (VALUES ROW(1, 2)) v(a, b)"},
		{name: "insert values unchanged", from: postgres, to: mysql,
			in: "INSERT INTO t VALUES (1, 2)", want: "INSERT INTO t VALUES (1, 2)"},
		{name: "kept for sqlserver", from: generic, to: sqlserver,
			in: "SELECT * FROM (VALUES (1, 2)) AS v(a, b)", want: "SELECT * FROM (VALUES (1, 2)) v(a, b)"},
		// SQL Server has no VALUES statement (a table value constructor is
		// a derived table or INSERT rows only).
		{name: "statement refused for sqlserver", from: generic, to: sqlserver, in: "VALUES (1, 2)",
			wantErr: "VALUES query as a statement"},
	})
}

func TestRewrites_SQLiteSource(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "pipes to sqlserver", from: sqlite, to: sqlserver,
			in: "SELECT a || b FROM t", want: "SELECT CAST(a AS NVARCHAR(MAX)) + CAST(b AS NVARCHAR(MAX)) FROM t"},
		{name: "limit -1 to mysql", from: sqlite, to: mysql, in: "SELECT a FROM t LIMIT -1", want: "SELECT a FROM t"},
		{name: "limit -1 offset to mysql", from: sqlite, to: mysql,
			in: "SELECT a FROM t LIMIT -1 OFFSET 5", want: "SELECT a FROM t LIMIT 18446744073709551615 OFFSET 5"},
		{name: "limit -1 offset to postgres", from: sqlite, to: postgres,
			in: "SELECT a FROM t LIMIT -1 OFFSET 5", want: "SELECT a FROM t OFFSET 5"},
		{name: "positive limit kept", from: sqlite, to: mysql, in: "SELECT a FROM t LIMIT 3", want: "SELECT a FROM t LIMIT 3"},
		{name: "autoincrement to mysql", from: sqlite, to: mysql,
			in:   "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)",
			want: "CREATE TABLE t (id INTEGER PRIMARY KEY AUTO_INCREMENT)"},
		{name: "autoincrement to postgres", from: sqlite, to: postgres,
			in: "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)", want: "CREATE TABLE t (id SERIAL PRIMARY KEY)"},
		{name: "autoincrement to sqlserver", from: sqlite, to: sqlserver,
			in:   "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)",
			want: "CREATE TABLE t (id INTEGER PRIMARY KEY IDENTITY(1,1))"},
		{name: "insert or ignore to mysql", from: sqlite, to: mysql,
			in: "INSERT OR IGNORE INTO t VALUES (1)", want: "INSERT IGNORE INTO t VALUES (1)"},
		{name: "insert or ignore to postgres", from: sqlite, to: postgres,
			in: "INSERT OR IGNORE INTO t VALUES (1)", want: "INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING"},
		{name: "insert or ignore kept for generic", from: sqlite, to: generic,
			in: "INSERT OR IGNORE INTO t VALUES (1)", want: "INSERT OR IGNORE INTO t VALUES (1)"},
		{name: "autoincrement unsigned to sqlite", from: mysql, to: sqlite,
			in:   "CREATE TABLE t (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY)",
			want: "CREATE TABLE t (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT)"},
		{name: "insert or replace refused", from: sqlite, to: postgres,
			in: "INSERT OR REPLACE INTO t VALUES (1)", wantErr: "INSERT OR REPLACE"},
	})
}

func TestRewrites_AutoIncrementTargets(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "mysql to sqlserver", from: mysql, to: sqlserver,
			in:   "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
			want: "CREATE TABLE t (id INT IDENTITY(1,1) PRIMARY KEY)"},
		{name: "sqlserver to mysql", from: sqlserver, to: mysql,
			in:   "CREATE TABLE t (id INT IDENTITY(1,1) PRIMARY KEY)",
			want: "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)"},
		{name: "sqlserver custom seed refused", from: sqlserver, to: postgres,
			in: "CREATE TABLE t (id INT IDENTITY(10,5) PRIMARY KEY)", wantErr: "IDENTITY"},
		{name: "mysql to sqlite inline pk", from: mysql, to: sqlite,
			in:   "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, n VARCHAR(10))",
			want: "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, n VARCHAR(10))"},
		{name: "mysql to oracle", from: mysql, to: oracle,
			in:   "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
			want: "CREATE TABLE t (id INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY)"},
		{name: "mysql to sqlite table pk", from: mysql, to: sqlite,
			in:   "CREATE TABLE t (id INT AUTO_INCREMENT, PRIMARY KEY (id))",
			want: "CREATE TABLE t (id INTEGER, PRIMARY KEY (id))"},
	})
}

func TestRewrites_PortableFunctions(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "iff to postgres", from: snowflake, to: postgres,
			in: "SELECT IFF(a > 1, 'x', 'y') FROM t", want: "SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t"},
		{name: "iff kept for snowflake", from: postgres, to: snowflake,
			in: "SELECT IFF(a > 1, 'x', 'y') FROM t", want: "SELECT IFF(a > 1, 'x', 'y') FROM t"},
		{name: "zeroifnull", from: snowflake, to: mysql,
			in: "SELECT ZEROIFNULL(a) FROM t", want: "SELECT COALESCE(a, 0) FROM t"},
		{name: "nullifzero", from: snowflake, to: postgres,
			in: "SELECT NULLIFZERO(a) FROM t", want: "SELECT NULLIF(a, 0) FROM t"},
		{name: "isnull to postgres", from: sqlserver, to: postgres,
			in: "SELECT ISNULL(a, 0) FROM t", want: "SELECT COALESCE(a, 0) FROM t"},
		{name: "ifnull to postgres", from: mysql, to: postgres,
			in: "SELECT IFNULL(a, 0) FROM t", want: "SELECT COALESCE(a, 0) FROM t"},
		{name: "nvl to mysql", from: oracle, to: mysql,
			in: "SELECT NVL(a, 0) FROM t", want: "SELECT COALESCE(a, 0) FROM t"},
		{name: "mysql one-argument isnull kept", from: mysql, to: mariadb,
			in: "SELECT ISNULL(a) FROM t", want: "SELECT ISNULL(a) FROM t"},
		{name: "ifnull kept for sqlite", from: mysql, to: sqlite,
			in: "SELECT IFNULL(a, 0) FROM t", want: "SELECT IFNULL(a, 0) FROM t"},
		{name: "getdate to postgres", from: sqlserver, to: postgres,
			in: "SELECT GETDATE()", want: "SELECT CURRENT_TIMESTAMP"},
		{name: "now to sqlserver", from: postgres, to: sqlserver,
			in: "SELECT NOW()", want: "SELECT GETDATE()"},
	})
}

func TestRewrites_ClickHouseSource(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "equality and count", from: clickhouse, to: postgres,
			in:   "SELECT count() FROM t WHERE a == 1",
			want: "SELECT COUNT(*) FROM t WHERE a = 1"},
		{name: "types to postgres", from: clickhouse, to: postgres,
			in:   "CREATE TABLE t (a UInt64, b String, c Nullable(Int32), d LowCardinality(String), e DateTime)",
			want: "CREATE TABLE t (a NUMERIC(20,0), b TEXT, c INTEGER, d TEXT, e TIMESTAMP)"},
		{name: "types to mysql", from: clickhouse, to: mysql,
			in:   "CREATE TABLE t (a UInt64, b String, c Float64)",
			want: "CREATE TABLE t (a BIGINT UNSIGNED, b LONGTEXT, c DOUBLE)"},
		{name: "types to sqlserver", from: clickhouse, to: sqlserver,
			in:   "CREATE TABLE t (a UInt32, b String, c Bool)",
			want: "CREATE TABLE t (a BIGINT, b NVARCHAR(MAX), c BIT)"},
		{name: "pipes to sqlserver", from: clickhouse, to: sqlserver,
			in: "SELECT a || b FROM t", want: "SELECT CAST(a AS NVARCHAR(MAX)) + CAST(b AS NVARCHAR(MAX)) FROM t"},
		{name: "true to sqlserver", from: clickhouse, to: sqlserver,
			in: "SELECT 1 FROM t WHERE a = true", want: "SELECT 1 FROM t WHERE a = 1"},
	})
}

func TestRewrites_SQLServerSourceTypes(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "nvarchar to postgres", from: sqlserver, to: postgres,
			in:   "CREATE TABLE t (a NVARCHAR(100), b NVARCHAR(MAX), c BIT, d DATETIME2, e UNIQUEIDENTIFIER)",
			want: "CREATE TABLE t (a VARCHAR(100), b TEXT, c BOOLEAN, d TIMESTAMP, e UUID)"},
		{name: "cast type", from: sqlserver, to: postgres,
			in: "SELECT CAST(a AS NVARCHAR(10)) FROM t", want: "SELECT CAST(a AS VARCHAR(10)) FROM t"},
		{name: "varchar kept", from: sqlserver, to: postgres,
			in: "CREATE TABLE t (a VARCHAR(100))", want: "CREATE TABLE t (a VARCHAR(100))"},
	})
}

func TestRewrites_MySQLDisplayWidth(t *testing.T) {
	runRewriteCases(t, []rewriteCase{
		{name: "sqlserver", from: mysql, to: sqlserver,
			in:   "CREATE TABLE t (n INT(11), b BIGINT(20), f TINYINT(1))",
			want: "CREATE TABLE t (n INT, b BIGINT, f BIT)"},
		{name: "oracle", from: mariadb, to: oracle,
			in: "CREATE TABLE t (n INT(11), f TINYINT(1))", want: "CREATE TABLE t (n INT, f NUMBER(1))"},
		{name: "postgres still uses boolean", from: mysql, to: postgres,
			in: "CREATE TABLE t (f TINYINT(1))", want: "CREATE TABLE t (f BOOLEAN)"},
	})
}
