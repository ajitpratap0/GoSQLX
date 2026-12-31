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

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

const (
	my  = keywords.DialectMySQL
	mar = keywords.DialectMariaDB
	pg  = keywords.DialectPostgreSQL
	sl  = keywords.DialectSQLite
	ms  = keywords.DialectSQLServer
	ora = keywords.DialectOracle
	sf  = keywords.DialectSnowflake
	ch  = keywords.DialectClickHouse
	gen = keywords.DialectGeneric
)

// TestTranspileTranslatesSemanticHazards pins the constructs whose meaning
// differs between dialects and that have an exact equivalent: they are
// translated, never passed through.
func TestTranspileTranslatesSemanticHazards(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"clickhouse SETTINGS", `SELECT a FROM t SETTINGS max_threads = 1`, ch, pg, "SELECT a FROM t"},
		{"mysql group_concat to oracle", `SELECT GROUP_CONCAT(a) FROM t`, my, ora, `SELECT LISTAGG(a, ',') FROM t`},
		{"mysql group_concat to sqlserver", `SELECT GROUP_CONCAT(a) FROM t`, my, ms, `SELECT STRING_AGG(a, ',') FROM t`},
		{"clickhouse PREWHERE", `SELECT a FROM t PREWHERE b = 1`, ch, my, "SELECT a FROM t WHERE b = 1"},
		{"clickhouse LIMIT BY", `SELECT a FROM t ORDER BY a LIMIT 1 BY a`, ch, pg, `SELECT a FROM (SELECT a, ROW_NUMBER() OVER (PARTITION BY a ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 <= 1 ORDER BY a`},
		{"snowflake qualify", `SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1`, sf, pg, `SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1`},
		{"mariadb delete order limit", `DELETE FROM t ORDER BY a LIMIT 2`, mar, pg, "DELETE FROM t WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM t ORDER BY a NULLS FIRST LIMIT 2)"},
		{"mariadb returning to sqlserver", `INSERT INTO t VALUES (1) RETURNING id`, mar, ms, "INSERT INTO t OUTPUT INSERTED.id VALUES (1)"},
		{"sqlserver table hint", `SELECT a FROM t WITH (NOLOCK)`, ms, my, `SELECT a FROM t`},
		{"pg distinct on to mysql", `SELECT DISTINCT ON (a) a, b FROM t`, pg, my, `SELECT a, b FROM (SELECT a, b, ROW_NUMBER() OVER (PARTITION BY a ORDER BY a) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1`},
		{"mysql double quotes are a string", `SELECT * FROM users WHERE name = "Bob"`, my, pg, `SELECT * FROM users WHERE name = 'Bob'`},
		{"mariadb double quotes are a string", `SELECT * FROM users WHERE name = "bob"`, mar, pg, `SELECT * FROM users WHERE name = 'bob'`},
		{"mysql double quoted string to sqlserver", `SELECT * FROM users WHERE name = "Bob"`, my, ms, `SELECT * FROM users WHERE name = 'Bob'`},
		{"mysql double quoted string with quote", `SELECT "it's"`, my, pg, `SELECT 'it''s'`},
		{"mysql backticks stay names", "SELECT `a` FROM `t`", my, pg, `SELECT a FROM t`},
		{"sqlserver plus concatenates to postgres", `SELECT 'a' + 'b' AS s`, ms, pg, `SELECT 'a' || 'b' AS s`},
		{"sqlserver plus N string to mysql", `SELECT N'a' + b`, ms, my, `SELECT CONCAT('a', b)`},
		{"sqlserver literal plus chain to oracle", `SELECT 'a' + ' ' + 'b'`, ms, ora, `SELECT 'a' || ' ' || 'b' FROM DUAL`},
		{"sqlserver numeric plus stays", `SELECT a + 1 FROM t`, ms, my, `SELECT a + 1 FROM t`},
		{"sqlserver isnull", `SELECT ISNULL(a, 0) FROM t`, ms, pg, `SELECT COALESCE(a, 0) FROM t`},
		{"oracle nvl", `SELECT NVL(a, 0) FROM t`, ora, pg, `SELECT COALESCE(a, 0) FROM t`},
		{"oracle nvl to snowflake is native", `SELECT NVL(a, 0) FROM t`, ora, sf, `SELECT NVL(a, 0) FROM t`},
		{"pg concat to sqlserver", `SELECT a || b FROM t`, pg, ms, `SELECT CAST(a AS NVARCHAR(MAX)) + CAST(b AS NVARCHAR(MAX)) FROM t`},
		{"pg concat literal to sqlserver", `SELECT 'x' || a FROM t`, pg, ms, `SELECT 'x' + CAST(a AS NVARCHAR(MAX)) FROM t`},
		{"oracle sysdate", `SELECT SYSDATE FROM t`, ora, pg, `SELECT CURRENT_TIMESTAMP FROM t`},
		{"oracle sysdate comparison", `SELECT a FROM t WHERE d < SYSDATE`, ora, my, `SELECT a FROM t WHERE d < CURRENT_TIMESTAMP`},
		{"sqlserver getdate", `SELECT GETDATE()`, ms, pg, `SELECT CURRENT_TIMESTAMP`},
		{"sqlserver getdate in call", `SELECT CAST(GETDATE() AS DATE)`, ms, sl, `SELECT DATE(CURRENT_TIMESTAMP)`},
		{"oracle nextval to pg", `SELECT s.NEXTVAL FROM dual`, ora, pg, `SELECT nextval('s')`},
		{"oracle outer join", `SELECT * FROM a, b WHERE a.x = b.x(+)`, ora, pg, "SELECT * FROM a LEFT JOIN b ON a.x = b.x"},
		{"oracle dual dropped", `SELECT 1 FROM DUAL`, ora, pg, `SELECT 1`},
		{"oracle dual dropped sqlserver", `SELECT SYSDATE FROM dual`, ora, ms, `SELECT CURRENT_TIMESTAMP`},
		{"oracle dual where", `SELECT 1 FROM dual WHERE 1 = 1`, ora, sl, `SELECT 1 WHERE 1 = 1`},
		{"oracle dual kept for mysql", `SELECT 1 FROM dual`, ora, my, `SELECT 1 FROM dual`},
		{"oracle subquery dual", `SELECT (SELECT 1 FROM dual) FROM t`, ora, pg, `SELECT (SELECT 1) FROM t`},
		{"snowflake dateadd to sqlserver", `SELECT DATEADD(day, 1, a) FROM t`, sf, ms, `SELECT DATEADD(day, 1, a) FROM t`},
		{"sqlserver dateadd", `SELECT DATEADD(day, 1, d) FROM t`, ms, pg, `SELECT d + INTERVAL '1 DAY' FROM t`},
		{"oracle trunc sysdate arithmetic", `SELECT TRUNC(SYSDATE) - 1 FROM dual`, ora, pg, "SELECT CURRENT_DATE - INTERVAL '1 DAY'"},
		{"oracle sysdate arithmetic", `SELECT SYSDATE - 30 FROM t`, ora, pg, `SELECT CURRENT_TIMESTAMP - INTERVAL '30 DAY' FROM t`},
		{"oracle sysdate parenthesised plus", `SELECT (SYSDATE) + 1 FROM t`, ora, my, `SELECT DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 1 DAY) FROM t`},
		{"snowflake dateadd to postgres", `SELECT DATEADD(day, 1, a) FROM t`, sf, pg, `SELECT a + INTERVAL '1 DAY' FROM t`},
		{"snowflake dateadd to mysql", `SELECT DATEADD(day, 1, a) FROM t`, sf, my, `SELECT DATE_ADD(a, INTERVAL 1 DAY) FROM t`},
		{"mysql date_format", `SELECT DATE_FORMAT(a, '%Y') FROM t`, my, ora, `SELECT TO_CHAR(a, 'YYYY') FROM t`},
		{"mysql date_format to sqlite", `SELECT DATE_FORMAT(a, '%Y') FROM t`, my, sl, `SELECT strftime('%Y', a) FROM t`},
		{"mysql date_sub", `SELECT DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 1 DAY)`, my, ora, `SELECT CURRENT_TIMESTAMP - NUMTODSINTERVAL(1, 'DAY') FROM DUAL`},
		{"mysql date_sub to sqlite", `SELECT DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 1 DAY)`, my, sl, `SELECT datetime('now', '-1 days')`},
		{"oracle decode", `SELECT DECODE(a, 1, 'x', 'y') FROM t`, ora, pg, `SELECT CASE WHEN a = 1 THEN 'x' ELSE 'y' END FROM t`},
		{"snowflake div0", `SELECT DIV0(a, b) FROM t`, sf, pg, `SELECT CASE WHEN b = 0 THEN 0 ELSE a * 1.0 / b END FROM t`},
		{"sqlserver convert to sqlite", `SELECT CONVERT(VARCHAR(10), a) + b FROM t`, ms, sl, `SELECT CAST(a AS VARCHAR(10)) || b FROM t`},
		{"array to clickhouse", `SELECT ARRAY[1, 2]`, pg, ch, `SELECT [1, 2]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err != nil {
				t.Fatalf("Transpile(%q) error: %v", tc.sql, err)
			}
			if got != tc.want {
				t.Errorf("Transpile(%q)\n got: %s\nwant: %s", tc.sql, got, tc.want)
			}
		})
	}
}

// TestTranspileFailsClosed pins the inputs that now error instead of emitting
// SQL the target rejects or reads differently.
func TestTranspileFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string // substring of the construct name
	}{
		{"clickhouse FINAL", `SELECT user_id FROM events FINAL LIMIT 3`, ch, pg, "FINAL"},
		{"clickhouse SAMPLE", `SELECT a FROM t SAMPLE 0.1`, ch, pg, "SAMPLE"},
		{"clickhouse ARRAY JOIN", `SELECT a FROM t ARRAY JOIN arr AS a`, ch, pg, "ARRAY JOIN"},
		{"on duplicate key", `INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my, pg, "ON DUPLICATE KEY"},
		{"mysql engine", `CREATE TABLE t (a INT) ENGINE=InnoDB`, my, pg, "table option"},
		{"mysql unsigned", `CREATE TABLE t (a INT UNSIGNED)`, my, pg, "UNSIGNED"},
		{"mysql cast unsigned", `SELECT CAST(a AS UNSIGNED)`, my, pg, "UNSIGNED"},
		{"mariadb replace", `REPLACE INTO t VALUES (1)`, mar, pg, "REPLACE"},
		{"mariadb insert ignore", `INSERT IGNORE INTO t VALUES (1)`, mar, pg, "IGNORE"},
		{"mariadb returning to mysql", `INSERT INTO t VALUES (1) RETURNING id`, mar, my, "RETURNING"},
		{"mariadb system_time", `SELECT * FROM t FOR SYSTEM_TIME AS OF '2020-01-01'`, mar, pg, "SYSTEM_TIME"},
		{"mariadb sequence", `CREATE SEQUENCE s`, mar, my, "sequence"},
		{"sequence to sqlite", `CREATE SEQUENCE s`, pg, sl, "sequence"},
		{"generic sequence to mysql", `CREATE SEQUENCE s`, gen, my, "sequence"},
		{"oracle rownum", `SELECT * FROM t WHERE ROWNUM <= 5 ORDER BY id`, ora, pg, "ROWNUM"},
		{"oracle connect by", `SELECT id FROM t CONNECT BY PRIOR id = pid`, ora, pg, "CONNECT BY"},
		{"oracle bind", `SELECT * FROM t WHERE id = :id`, ora, pg, "bind variable :id"},
		{"oracle trunc current_date to a month", `SELECT TRUNC(CURRENT_DATE, 'MM') FROM dual`, ora, pg, "Oracle CURRENT_DATE in TRUNC"},
		{"oracle round sysdate", `SELECT ROUND(SYSDATE, 'MM') FROM dual`, ora, my, "Oracle SYSDATE in ROUND"},
		{"oracle current_date arithmetic", `SELECT d - CURRENT_DATE FROM t`, ora, my, "Oracle CURRENT_DATE in date arithmetic"},
		{"sqlserver getdate arithmetic", `SELECT GETDATE() - 1`, ms, pg, "GETDATE() in date arithmetic"},
		{"sqlserver getdate plus", `SELECT 1 + GETDATE()`, ms, my, "GETDATE() in date arithmetic"},
		{"oracle dual with alias", `SELECT d.dummy FROM dual d`, ora, pg, "DUAL"},
		{"oracle dual with join", `SELECT 1 FROM dual, t`, ora, pg, "DUAL"},
		{"snowflake div0null", `SELECT DIV0NULL(a, b) FROM t`, sf, my, "DIV0NULL"},
		{"snowflake try_to_number", `SELECT TRY_TO_NUMBER(a) FROM t`, sf, pg, "TRY_TO_NUMBER"},
		{"snowflake try_to_date", `SELECT try_to_date(a) FROM t`, sf, ms, "TRY_TO_DATE"},
		{"clickhouse engine to pg", `CREATE TABLE t (a UInt8) ENGINE=Memory`, ch, pg, "ENGINE"},
		{"oracle currval to mysql", `INSERT INTO t VALUES (s.currval)`, ora, my, "CURRVAL"},
		{"pg array to sqlserver", `SELECT ARRAY[1, 2]`, pg, ms, "ARRAY"},
		{"pg array to mysql", `SELECT ARRAY[1, 2]`, pg, my, "ARRAY"},
		{"pg on conflict to clickhouse", `INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO NOTHING`, pg, ch, "ON CONFLICT"},
		{"pg returning to oracle needs into", `INSERT INTO t (a) VALUES (1) RETURNING a`, pg, ora, "RETURNING"},
		{"pg for update to sqlserver", `SELECT a FROM t FOR UPDATE`, pg, ms, "locking"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err == nil {
				t.Fatalf("Transpile(%q, %s->%s) = %q, want error naming %q", tc.sql, tc.from, tc.to, got, tc.want)
			}
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %v is not an *UnsupportedConstructError", err)
			}
			if uc.Target != tc.to {
				t.Errorf("Target = %q, want %q", uc.Target, tc.to)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Errorf("error %q does not name %q", err, tc.want)
			}
			if got != "" {
				t.Errorf("result = %q, want empty on error", got)
			}
		})
	}
}

// TestTranspileSameDialectNeverFails keeps from == to a plain reformat.
func TestTranspileSameDialectNeverFails(t *testing.T) {
	for _, tc := range []struct {
		sql string
		d   keywords.SQLDialect
	}{
		{`SELECT user_id FROM events FINAL LIMIT 3`, ch},
		{`INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my},
		{`SELECT 'a' + 'b'`, ms},
		{`SELECT * FROM t WHERE ROWNUM <= 5`, ora},
	} {
		if _, err := Transpile(tc.sql, tc.d, tc.d); err != nil {
			t.Errorf("Transpile(%q, %s, %s) error: %v", tc.sql, tc.d, tc.d, err)
		}
	}
}

// TestTranspileSupportedPairsStillWork guards the constructs each target does
// accept: the tables must not refuse what the target can run.
func TestTranspileSupportedPairsStillWork(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{`INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my, mar},
		{`SELECT a FROM t FINAL`, ch, ch},
		{`INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO NOTHING`, pg, sl},
		{`SELECT a FROM t WITH (NOLOCK)`, ms, ms},
		{`CREATE SEQUENCE s`, pg, ora},
		{`SELECT a || b FROM t`, pg, sl},
		{`INSERT INTO t (a) VALUES (1) RETURNING a`, pg, sl},
	}
	for _, tc := range cases {
		if _, err := Transpile(tc.sql, tc.from, tc.to); err != nil {
			t.Errorf("Transpile(%q, %s -> %s) error: %v", tc.sql, tc.from, tc.to, err)
		}
	}
}

// TestUnsupportedConstructPosition checks the error carries the position of
// the construct, not just its name.
func TestUnsupportedConstructPosition(t *testing.T) {
	_, err := Transpile("SELECT 1;\nSELECT user_id FROM events FINAL", ch, pg)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) {
		t.Fatalf("want *UnsupportedConstructError, got %v", err)
	}
	if uc.Pos.Line != 2 {
		t.Errorf("Pos.Line = %d, want 2 (error: %v)", uc.Pos.Line, err)
	}
}

// TestVerifyTargetCatchAll covers the final re-parse: output the target
// parser rejects is an error that names the rejected text.
func TestVerifyTargetCatchAll(t *testing.T) {
	err := verifyTarget("SELECT a FROM t WHERE b ILIKE 'x'", ms)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) || !uc.Output || uc.Target != ms {
		t.Fatalf("verifyTarget error = %v, want an Output *UnsupportedConstructError for sqlserver", err)
	}
	if err := verifyTarget("SELECT a FROM t", ms); err != nil {
		t.Errorf("valid output rejected: %v", err)
	}
}

// TestTranspileDoubleQuotedStrings pins that a "text" string of MySQL,
// MariaDB and BigQuery never becomes a column reference in the target.
func TestTranspileDoubleQuotedStrings(t *testing.T) {
	cases := []struct {
		from, to keywords.SQLDialect
		sql      string
		want     string
	}{
		{my, pg, `SELECT * FROM users WHERE name = "Bob"`, `SELECT * FROM users WHERE name = 'Bob'`},
		{mar, pg, `SELECT * FROM users WHERE name = "bob"`, `SELECT * FROM users WHERE name = 'bob'`},
		{mar, my, `SELECT * FROM t WHERE n = "x" OR "y" = n`, `SELECT * FROM t WHERE n = 'x' OR 'y' = n`},
		{keywords.DialectBigQuery, pg, `SELECT * FROM t WHERE n = "Bob"`, `SELECT * FROM t WHERE n = 'Bob'`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil {
			t.Errorf("Transpile(%q, %s->%s): %v", tc.sql, tc.from, tc.to, err)
		} else if got != tc.want {
			t.Errorf("Transpile(%q, %s->%s)\n got: %s\nwant: %s", tc.sql, tc.from, tc.to, got, tc.want)
		}
	}
}

// TestTranspileDoubleQuotedStringSlots pins that a "text" string is a string
// in every value position, not only in the common clauses, and that names
// written with double quotes in name positions keep working.
func TestTranspileDoubleQuotedStringSlots(t *testing.T) {
	cases := []struct {
		name     string
		from, to keywords.SQLDialect
		sql      string
		want     string
	}{
		{"call argument", my, pg, `CALL p("x")`, `CALL p('x')`},
		{"function argument", my, pg, `SELECT COALESCE(a, "x") FROM t`, `SELECT COALESCE(a, 'x') FROM t`},
		{"alter default", my, pg, `ALTER TABLE t ALTER COLUMN a SET DEFAULT "x"`, `ALTER TABLE t ALTER COLUMN a SET DEFAULT 'x'`},
		{"insert returning", mar, pg, `INSERT INTO t VALUES (1) RETURNING "x"`, `INSERT INTO t VALUES (1) RETURNING 'x'`},
		{"update value", my, pg, `UPDATE t SET a = "x"`, `UPDATE t SET a = 'x'`},
		{"between", my, pg, `SELECT * FROM t WHERE a BETWEEN "a" AND "b"`, `SELECT * FROM t WHERE a BETWEEN 'a' AND 'b'`},
		{"in list", my, pg, `SELECT * FROM t WHERE a IN ("a", "b")`, `SELECT * FROM t WHERE a IN ('a', 'b')`},
		{"case", my, pg, `SELECT CASE WHEN a = "x" THEN "y" ELSE "z" END FROM t`, `SELECT CASE WHEN a = 'x' THEN 'y' ELSE 'z' END FROM t`},
		{"set column name stays a name", my, pg, `UPDATE t SET "a" = 1`, `UPDATE t SET a = 1`},
		{"using column stays a name", my, pg, `SELECT * FROM t JOIN u USING ("a")`, `SELECT * FROM t INNER JOIN u USING (a)`},
		{"insert column list stays names", my, pg, `INSERT INTO t ("a", "b") VALUES (1, 2)`, `INSERT INTO t (a, b) VALUES (1, 2)`},
		{"same dialect keeps the string", my, my, `SELECT * FROM t WHERE a = "b"`, `SELECT * FROM t WHERE a = 'b'`},
		{"same dialect mariadb", mar, mar, `SELECT "b"`, `SELECT 'b'`},
		{"order by string to mysql family", my, mar, `SELECT a FROM t ORDER BY "a"`, `SELECT a FROM t ORDER BY 'a'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err != nil {
				t.Fatalf("Transpile(%q): %v", tc.sql, err)
			}
			if got != tc.want {
				t.Errorf("Transpile(%q)\n got: %s\nwant: %s", tc.sql, got, tc.want)
			}
		})
	}
}

// TestTranspileMoreFailClosed pins constructs found by review: they error
// with an UnsupportedConstructError instead of passing through.
func TestTranspileMoreFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"mysql order by dq string to pg", `SELECT a FROM t ORDER BY "a"`, my, pg, "ORDER BY"},
		{"mysql group by dq string to pg", `SELECT COUNT(*) AS cnt FROM t GROUP BY "cnt"`, my, pg, "GROUP BY"},
		{"mysql date_format to sqlserver", `SELECT DATE_FORMAT(a, '%Y') FROM t`, my, ms, "DATE_FORMAT"},
		{"mysql unix_timestamp", `SELECT UNIX_TIMESTAMP() FROM t`, my, ora, "UNIX_TIMESTAMP"},
		{"pg interval to sqlite", `SELECT d + INTERVAL '3 MONTH' FROM t`, pg, sl, "INTERVAL"},
		{"oracle months_between", `SELECT MONTHS_BETWEEN(SYSDATE, x) FROM t`, ora, pg, "MONTHS_BETWEEN"},
		{"oracle wrapped sysdate arithmetic", `SELECT CAST(SYSDATE AS DATE) - 1 FROM dual`, ora, pg, "SYSDATE"},
		{"sqlserver plus column to oracle", `SELECT a + 'b' FROM t`, ms, ora, "NULL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err == nil {
				t.Fatalf("Transpile(%q, %s->%s) = %q, want error", tc.sql, tc.from, tc.to, got)
			}
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %v is not an *UnsupportedConstructError", err)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Errorf("error %q does not name %q", err, tc.want)
			}
		})
	}
}

// TestTranspileSQLServerPlusStrings pins that a T-SQL + chain with an operand
// that is provably a string is concatenation in the target.
func TestTranspileSQLServerPlusStrings(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{`SELECT CAST(a AS VARCHAR(10)) + b FROM t`, ms, pg, `SELECT CAST(a AS VARCHAR(10)) || b FROM t`},
		{`SELECT UPPER(a) + b FROM t`, ms, my, `SELECT CONCAT(UPPER(a), b) FROM t`},
		{`SELECT 'x' + 'y'`, ms, ora, `SELECT 'x' || 'y' FROM DUAL`},
		{`SELECT a + b FROM t`, ms, my, `SELECT a + b FROM t`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil {
			t.Errorf("Transpile(%q): %v", tc.sql, err)
		} else if got != tc.want {
			t.Errorf("Transpile(%q)\n got: %s\nwant: %s", tc.sql, got, tc.want)
		}
	}
}
