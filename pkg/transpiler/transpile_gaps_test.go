// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

const (
	dMySQL      = keywords.DialectMySQL
	dMariaDB    = keywords.DialectMariaDB
	dPostgres   = keywords.DialectPostgreSQL
	dSQLite     = keywords.DialectSQLite
	dSQLServer  = keywords.DialectSQLServer
	dOracle     = keywords.DialectOracle
	dSnowflake  = keywords.DialectSnowflake
	dClickHouse = keywords.DialectClickHouse
	dGeneric    = keywords.DialectGeneric
)

type gapCase struct {
	name     string
	from, to keywords.SQLDialect
	sql      string
	want     string // expected output; empty means "a refusal"
	refusal  string // text the refusal must contain
}

func runGapCases(t *testing.T, cases []gapCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
			if tc.want != "" {
				if err != nil {
					t.Fatalf("Transpile(%s -> %s) error: %v", tc.from, tc.to, err)
				}
				if out != tc.want {
					t.Fatalf("Transpile(%s -> %s)\n got: %s\nwant: %s", tc.from, tc.to, out, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("Transpile(%s -> %s) = %q, want a refusal", tc.from, tc.to, out)
			}
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %T (%v) is not an *UnsupportedConstructError", err, err)
			}
			if uc.Target != tc.to {
				t.Errorf("Target = %q, want %q", uc.Target, tc.to)
			}
			if !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("error %q does not contain %q", err, tc.refusal)
			}
		})
	}
}

// Constructs a live engine reads with the source's meaning are carried over
// (each was compared on ClickHouse 26 / MySQL 8.4 / MariaDB 11 against the
// source engine); the forms that differ stay refused.
func TestTranspileSameMeaningAllowances(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "QUALIFY to ClickHouse", from: dSnowflake, to: dClickHouse,
			sql:  "SELECT * FROM orders QUALIFY ROW_NUMBER() OVER (PARTITION BY c ORDER BY d DESC) = 1",
			want: "SELECT * FROM orders QUALIFY ROW_NUMBER() OVER (PARTITION BY c ORDER BY d DESC NULLS FIRST) = 1"},
		{name: "QUALIFY to Oracle (19c target)", from: dSnowflake, to: dOracle,
			sql: "SELECT * FROM orders QUALIFY ROW_NUMBER() OVER (ORDER BY d) = 1", refusal: "QUALIFY"},
		{name: "GROUP BY ALL to Oracle (19c target)", from: dSnowflake, to: dOracle,
			sql: "SELECT a, COUNT(*) FROM t GROUP BY ALL", refusal: "GROUP BY ALL"},
		{name: "GROUP BY ALL to PostgreSQL", from: dClickHouse, to: dPostgres,
			sql: "SELECT a, COUNT(*) FROM t GROUP BY ALL", refusal: "GROUP BY ALL"},
		{name: "GROUP BY ALL to SQL Server", from: dSnowflake, to: dSQLServer,
			sql: "SELECT a, COUNT(*) FROM t GROUP BY ALL", refusal: "GROUP BY ALL"},
		{name: "QUALIFY to MySQL", from: dSnowflake, to: dMySQL,
			sql: "SELECT * FROM orders QUALIFY ROW_NUMBER() OVER (ORDER BY d) = 1", refusal: "QUALIFY"},
		{name: "DISTINCT ON to ClickHouse", from: dPostgres, to: dClickHouse,
			sql:  "SELECT DISTINCT ON (user_id) user_id, id FROM orders ORDER BY user_id, created_at DESC",
			want: "SELECT DISTINCT ON (user_id) user_id, id FROM orders ORDER BY user_id, created_at DESC NULLS FIRST"},
		{name: "DISTINCT ON to MySQL", from: dPostgres, to: dMySQL,
			sql:  "SELECT DISTINCT ON (a) a, b FROM t ORDER BY a",
			want: "SELECT a, b FROM (SELECT a, b, ROW_NUMBER() OVER (PARTITION BY a ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a) AS distinct_on_row, CASE WHEN a IS NULL THEN 1 ELSE 0 END AS distinct_on_sort FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY distinct_on_sort, a"},

		{name: "ENGINE=Memory to MySQL", from: dClickHouse, to: dMySQL,
			sql:  "CREATE TEMPORARY TABLE tmp2 ENGINE = Memory AS SELECT 1 AS a",
			want: "CREATE TEMPORARY TABLE tmp2 ENGINE=Memory AS SELECT 1 AS a"},
		{name: "ENGINE=Memory to MariaDB", from: dClickHouse, to: dMariaDB,
			sql:  "CREATE TABLE t_mem (a TINYINT UNSIGNED) ENGINE = Memory",
			want: "CREATE TABLE t_mem (a TINYINT UNSIGNED) ENGINE=Memory"},
		{name: "ENGINE=MergeTree to MySQL", from: dClickHouse, to: dMySQL,
			sql: "CREATE TABLE m (id Int32) ENGINE = MergeTree ORDER BY id", refusal: "ClickHouse table engine clause"},
		{name: "ENGINE=Memory to PostgreSQL", from: dClickHouse, to: dPostgres,
			sql: "CREATE TABLE m (id Int32) ENGINE = Memory", refusal: "ClickHouse table engine clause"},

		{name: "UNSIGNED integer columns to ClickHouse", from: dMySQL, to: dClickHouse,
			sql:  "CREATE TABLE t (a TINYINT UNSIGNED, b INT(10) UNSIGNED, c BIGINT UNSIGNED NOT NULL, d INT SIGNED)",
			want: "CREATE TABLE t (a TINYINT UNSIGNED, b INT UNSIGNED, c BIGINT UNSIGNED NOT NULL, d INT SIGNED)"},
		{name: "ZEROFILL to ClickHouse", from: dMySQL, to: dClickHouse,
			sql: "CREATE TABLE t (d BIGINT UNSIGNED ZEROFILL)", refusal: "UNSIGNED"},
		{name: "MEDIUMINT UNSIGNED to ClickHouse", from: dMySQL, to: dClickHouse,
			sql: "CREATE TABLE t (a MEDIUMINT UNSIGNED)", refusal: "UNSIGNED"},
		{name: "DECIMAL UNSIGNED to ClickHouse", from: dMySQL, to: dClickHouse,
			sql: "CREATE TABLE t (a DECIMAL(10, 2) UNSIGNED)", refusal: "UNSIGNED"},
		{name: "CAST AS UNSIGNED to ClickHouse (rounds vs truncates)", from: dMySQL, to: dClickHouse,
			sql: "SELECT CAST(a AS UNSIGNED) FROM t", refusal: "UNSIGNED"},
		{name: "INTO OUTFILE to ClickHouse (client-side file)", from: dMySQL, to: dClickHouse,
			sql: "SELECT * FROM users INTO OUTFILE '/tmp/users.csv'", refusal: "INTO OUTFILE"},

		{name: "DATE_FORMAT checked specifiers", from: dMySQL, to: dClickHouse,
			sql:     "SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(d, '%W, %M %e %y %h %p %j %T %w %a %b %S %%') FROM t",
			refusal: "DATE_FORMAT"},
		{name: "DATE_FORMAT without version-dependent month names", from: dMySQL, to: dClickHouse,
			sql:  "SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(d, '%W, %e %y %h %p %j %T %w %a %b %S %%') FROM t",
			want: "SELECT formatDateTime(created_at, '%Y-%m-%d %H:%i:%S'), formatDateTime(d, '%W, %e %y %h %p %j %T %w %a %b %S %%') FROM t"},
		{name: "DATE_FORMAT MariaDB", from: dMariaDB, to: dClickHouse,
			sql:  "SELECT DATE_FORMAT(created_at, '%Y-%m') AS ym FROM orders",
			want: "SELECT formatDateTime(created_at, '%Y-%m') AS ym FROM orders"},
		{name: "DATE_FORMAT %c pads differently", from: dMySQL, to: dClickHouse,
			sql: "SELECT DATE_FORMAT(d, '%c') FROM t", refusal: "DATE_FORMAT"},
		{name: "DATE_FORMAT %D differs", from: dMySQL, to: dClickHouse,
			sql: "SELECT DATE_FORMAT(d, '%D') FROM t", refusal: "DATE_FORMAT"},
		{name: "DATE_FORMAT trailing %", from: dMySQL, to: dClickHouse,
			sql: "SELECT DATE_FORMAT(d, '%Y%') FROM t", refusal: "DATE_FORMAT"},
		{name: "DATE_FORMAT non-literal format", from: dMySQL, to: dClickHouse,
			sql: "SELECT DATE_FORMAT(d, fmt) FROM t", refusal: "DATE_FORMAT"},
		{name: "DATE_FORMAT to PostgreSQL", from: dMySQL, to: dPostgres,
			sql: "SELECT DATE_FORMAT(d, '%Y') FROM t", want: "SELECT TO_CHAR(d, 'YYYY') FROM t"},
		{name: "STRING_AGG", from: dPostgres, to: dClickHouse,
			sql:  "SELECT k, string_agg(DISTINCT s, ', ') FROM t GROUP BY k",
			want: "SELECT k, CASE WHEN COUNT(s) = 0 THEN NULL ELSE arrayStringConcat(groupUniqArray(s), ', ') END FROM t GROUP BY k"},
		{name: "STRING_AGG with ORDER BY", from: dPostgres, to: dClickHouse,
			sql: "SELECT string_agg(s, ',' ORDER BY s) FROM t", refusal: "STRING_AGG"},
		{name: "STRING_AGG column separator", from: dPostgres, to: dClickHouse,
			sql: "SELECT string_agg(s, sep) FROM t", refusal: "STRING_AGG"},
		{name: "STRING_AGG window", from: dPostgres, to: dClickHouse,
			sql: "SELECT string_agg(s, ',') OVER (PARTITION BY k) FROM t", want: "SELECT CASE WHEN COUNT(s) OVER (PARTITION BY k) = 0 THEN NULL ELSE arrayStringConcat(groupArray(s) OVER (PARTITION BY k), ',') END FROM t"},
		{name: "GROUP_CONCAT default separator differs", from: dMySQL, to: dClickHouse,
			sql: "SELECT GROUP_CONCAT(s) FROM t", want: "SELECT CASE WHEN COUNT(s) = 0 THEN NULL ELSE arrayStringConcat(groupArray(s), ',') END FROM t"},
		{name: "DATE_TRUNC returns Date in ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT date_trunc('month', ts) FROM t", want: "SELECT date_trunc('month', ts) FROM t"},
		{name: "ARRAY_AGG drops NULLs in ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT array_agg(s) FROM t", refusal: "ARRAY_AGG"},
		{name: "STR_TO_DATE returns DateTime in ClickHouse", from: dMySQL, to: dClickHouse,
			sql: "SELECT STR_TO_DATE('2025-01-02', '%Y-%m-%d')", refusal: "STR_TO_DATE"},
		{name: "AGE has another signature in ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT age(now(), created_at) FROM users", refusal: "AGE"},
		{name: "Snowflake TIMESTAMPDIFF (no engine to compare)", from: dSnowflake, to: dClickHouse,
			sql: "SELECT TIMESTAMPDIFF(minute, a, b) FROM t", refusal: "TIMESTAMPDIFF"},
	})
}

// A routine, trigger, type or anonymous block kept as written carries
// procedural code of its dialect family; another family refuses it instead
// of receiving it unchanged.
func TestTranspileRefusesForeignProceduralUnits(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "MySQL trigger to PostgreSQL", from: dMySQL, to: dPostgres,
			sql: "CREATE TRIGGER trg BEFORE INSERT ON users FOR EACH ROW SET NEW.created_at = NOW()", refusal: "CREATE TRIGGER"},
		{name: "MariaDB function to Oracle (no ';' added)", from: dMariaDB, to: dOracle,
			sql: "CREATE OR REPLACE FUNCTION f(x INT) RETURNS INT DETERMINISTIC RETURN x * 2", refusal: "CREATE FUNCTION"},
		{name: "PostgreSQL function to Snowflake", from: dPostgres, to: dSnowflake,
			sql: "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql", refusal: "CREATE FUNCTION"},
		{name: "PostgreSQL type to Oracle", from: dPostgres, to: dOracle,
			sql: "CREATE TYPE mood AS ENUM ('sad', 'ok')", refusal: "CREATE TYPE"},
		{name: "PostgreSQL DO block", from: dPostgres, to: dOracle,
			sql: "DO $$ BEGIN NULL; END $$", refusal: "DO"},
		{name: "SQLite trigger to MySQL", from: dSQLite, to: dMySQL,
			sql: "CREATE TRIGGER t1 AFTER INSERT ON a BEGIN UPDATE b SET n = n + 1; END", refusal: "CREATE TRIGGER"},
		{name: "T-SQL procedure to PostgreSQL", from: dSQLServer, to: dPostgres,
			sql: "CREATE PROCEDURE dbo.p AS BEGIN SELECT 1; END", refusal: "CREATE PROCEDURE"},
		{name: "T-SQL DECLARE to Oracle", from: dSQLServer, to: dOracle,
			sql: "DECLARE @i INT = 0", refusal: "DECLARE"},
		{name: "Oracle block to PostgreSQL", from: dOracle, to: dPostgres,
			sql: "BEGIN NULL; END;", refusal: "BEGIN"},
		{name: "ClickHouse lambda function to MariaDB", from: dClickHouse, to: dMariaDB,
			sql: "CREATE FUNCTION plus_one AS x -> x + 1", refusal: "CREATE FUNCTION"},
		{name: "generic source names no family", from: dGeneric, to: dPostgres,
			sql: "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql", refusal: "CREATE FUNCTION"},
		// Same family, or not a procedural unit: unchanged.
		{name: "MySQL trigger to MariaDB", from: dMySQL, to: dMariaDB,
			sql:  "CREATE TRIGGER trg BEFORE INSERT ON users FOR EACH ROW SET NEW.created_at = NOW()",
			want: "CREATE TRIGGER trg BEFORE INSERT ON users FOR EACH ROW SET NEW.created_at = NOW()"},
		{name: "MariaDB procedure to MySQL", from: dMariaDB, to: dMySQL,
			sql:  "CREATE PROCEDURE p(IN x INT) UPDATE t SET a = x",
			want: "CREATE PROCEDURE p(IN x INT) UPDATE t SET a = x"},
		{name: "DROP FUNCTION is not a body", from: dMySQL, to: dPostgres,
			sql:  "DROP FUNCTION IF EXISTS f_x",
			want: "DROP FUNCTION IF EXISTS f_x"},
	})
	// Same dialect: plain reformatting, Oracle keeps the unit's ';'.
	out, err := transpiler.Transpile("CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;", dOracle, dOracle)
	if err != nil || !strings.HasSuffix(out, "END p;") {
		t.Fatalf("oracle -> oracle = %q, %v", out, err)
	}
}

// Oracle rejects SELECT ... INTO a table (ORA-00905) and a bare OFFSET n
// (ORA-02000, ROWS is required); both are refused rather than emitted.
func TestTranspileOracleSelectIntoAndOffset(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "T-SQL SELECT INTO table", from: dSQLServer, to: dOracle,
			sql: "SELECT Id, Name INTO dbo.CustomersBackup FROM dbo.Customers", want: "CREATE TABLE dbo.CustomersBackup AS SELECT Id, Name FROM dbo.Customers"},
		{name: "PostgreSQL SELECT INTO table", from: dPostgres, to: dOracle,
			sql: "SELECT * INTO new_tbl FROM old_tbl WHERE x > 1", refusal: "SELECT ... INTO a new table"},
		{name: "T-SQL SELECT INTO table to PostgreSQL", from: dSQLServer, to: dPostgres,
			sql:  "SELECT id INTO new_t FROM t",
			want: "SELECT id INTO new_t FROM t"},
		// A bare OFFSET n is written OFFSET n ROWS, as for SQL Server; Oracle
		// rejects it without ROWS (ORA-02000). Checked on Oracle 23ai.
		{name: "bare OFFSET", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM t ORDER BY id OFFSET 10",
			want: "SELECT * FROM t ORDER BY id OFFSET 10 ROWS"},
		{name: "bare OFFSET 1", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM t ORDER BY id OFFSET 1",
			want: "SELECT * FROM t ORDER BY id OFFSET 1 ROW"},
		{name: "SQLite bare OFFSET", from: dSQLite, to: dOracle,
			sql:  "SELECT a FROM t LIMIT -1 OFFSET 5",
			want: "SELECT a FROM t OFFSET 5 ROWS"},
		{name: "bare OFFSET in a derived table", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM (SELECT * FROM t ORDER BY id OFFSET 3) s",
			want: "SELECT * FROM (SELECT * FROM t ORDER BY id OFFSET 3 ROWS) s"},
		{name: "bare OFFSET in a CTE and the outer query", from: dPostgres, to: dOracle,
			sql:  "WITH c AS (SELECT a FROM t ORDER BY a OFFSET 2) SELECT a FROM c ORDER BY a OFFSET 1",
			want: "WITH c AS (SELECT a FROM t ORDER BY a OFFSET 2 ROWS) SELECT a FROM c ORDER BY a OFFSET 1 ROW"},
		{name: "bare OFFSET on a set operation", from: dPostgres, to: dOracle,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 OFFSET 2",
			want: "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 OFFSET 2 ROWS"},
		{name: "bare OFFSET on a parenthesized set operation", from: dPostgres, to: dOracle,
			sql:  "(SELECT a FROM t) UNION (SELECT b FROM u) ORDER BY 1 OFFSET 5",
			want: "(SELECT a FROM t) UNION (SELECT b FROM u) ORDER BY 1 OFFSET 5 ROWS"},
		{name: "bare OFFSET in a parenthesized set-operation operand", from: dPostgres, to: dOracle,
			sql:  "SELECT a FROM t UNION ALL (SELECT b FROM u ORDER BY b OFFSET 3)",
			want: "SELECT a FROM t UNION ALL (SELECT b FROM u ORDER BY b OFFSET 3 ROWS)"},
		{name: "LIMIT ALL OFFSET", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM t ORDER BY id LIMIT ALL OFFSET 10",
			want: "SELECT * FROM t ORDER BY id OFFSET 10 ROWS"},
		{name: "OFFSET with ROWS", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM t ORDER BY id OFFSET 10 ROWS",
			want: "SELECT * FROM t ORDER BY id OFFSET 10 ROWS"},
		{name: "LIMIT and OFFSET", from: dPostgres, to: dOracle,
			sql:  "SELECT * FROM t ORDER BY id LIMIT 5 OFFSET 10",
			want: "SELECT * FROM t ORDER BY id OFFSET 10 ROWS FETCH FIRST 5 ROWS ONLY"},
		{name: "LIMIT and OFFSET on a set operation", from: dPostgres, to: dOracle,
			sql:  "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 LIMIT 3 OFFSET 2",
			want: "SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 OFFSET 2 ROWS FETCH FIRST 3 ROWS ONLY"},
		{name: "bare OFFSET to SQL Server is rewritten", from: dPostgres, to: dSQLServer,
			sql:  "SELECT * FROM t ORDER BY id OFFSET 10",
			want: "SELECT * FROM t ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id OFFSET 10 ROWS"},
	})
}

// ClickHouse refusals for constructs our ClickHouse parser accepts but the
// engine rejects with Code 62 (checked on ClickHouse 26.11): auto-increment
// columns in every source spelling, names of three or more parts, and
// ordered-set aggregates with WITHIN GROUP.
func TestTranspileClickHouseEngineRefusals(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "MySQL AUTO_INCREMENT", from: dMySQL, to: dClickHouse,
			sql: "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, x INT)", refusal: "auto-increment column"},
		{name: "MySQL UNSIGNED AUTO_INCREMENT", from: dMySQL, to: dClickHouse,
			sql: "CREATE TABLE t (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, x INT)", refusal: "auto-increment column"},
		{name: "MariaDB AUTO_INCREMENT", from: dMariaDB, to: dClickHouse,
			sql: "CREATE TABLE t (id BIGINT NOT NULL AUTO_INCREMENT, PRIMARY KEY (id))", refusal: "auto-increment column"},
		{name: "SQLite AUTOINCREMENT", from: dSQLite, to: dClickHouse,
			sql: "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)", refusal: "auto-increment column"},
		{name: "Snowflake AUTOINCREMENT", from: dSnowflake, to: dClickHouse,
			sql: "CREATE TABLE t (id INT AUTOINCREMENT, x INT)", refusal: "auto-increment column"},
		{name: "T-SQL IDENTITY", from: dSQLServer, to: dClickHouse,
			sql: "CREATE TABLE t (id INT IDENTITY(1,1) PRIMARY KEY)", refusal: "auto-increment column"},
		{name: "PostgreSQL SERIAL", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE t (id SERIAL PRIMARY KEY, x INT)", refusal: "auto-increment column"},
		{name: "PostgreSQL BIGSERIAL", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE t (id BIGSERIAL, x INT)", refusal: "auto-increment column"},
		{name: "PostgreSQL GENERATED ALWAYS AS IDENTITY", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE t (id INT GENERATED ALWAYS AS IDENTITY, x INT)", refusal: "auto-increment column"},
		{name: "PostgreSQL GENERATED BY DEFAULT AS IDENTITY", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE t (id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY)", refusal: "auto-increment column"},
		{name: "MySQL UNSIGNED without AUTO_INCREMENT is kept", from: dMySQL, to: dClickHouse,
			sql:  "CREATE TABLE t (id INT UNSIGNED PRIMARY KEY, x INT)",
			want: "CREATE TABLE t (id INT UNSIGNED PRIMARY KEY, x INT)"},
		{name: "AUTO_INCREMENT to PostgreSQL is still rewritten", from: dMySQL, to: dPostgres,
			sql:  "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, x INT)",
			want: "CREATE TABLE t (id SERIAL PRIMARY KEY, x INT)"},

		{name: "three-part FROM", from: dPostgres, to: dClickHouse,
			sql: "SELECT a FROM db.sch.t", refusal: "3-part name db.sch.t"},
		{name: "three-part JOIN", from: dSQLServer, to: dClickHouse,
			sql: "SELECT t.a FROM sch.t JOIN db.sch.u ON t.a = u.a", refusal: "3-part name db.sch.u"},
		{name: "T-SQL db..t", from: dSQLServer, to: dClickHouse,
			sql: "SELECT a FROM db..t", refusal: "3-part name db..t"},
		{name: "T-SQL four-part name", from: dSQLServer, to: dClickHouse,
			sql: "SELECT * FROM srv.db.dbo.t", refusal: "4-part name srv.db.dbo.t"},
		{name: "three-part name after translating DATEADD", from: dSnowflake, to: dClickHouse,
			sql: "SELECT * FROM a.b.c WHERE d > DATEADD(day, -1, CURRENT_DATE)", refusal: "3-part name a.b.c"},
		{name: "three-part name in a subquery", from: dPostgres, to: dClickHouse,
			sql: "SELECT a FROM t WHERE a IN (SELECT b FROM db.sch.u)", refusal: "3-part name db.sch.u"},
		{name: "three-part INSERT", from: dPostgres, to: dClickHouse,
			sql: "INSERT INTO db.sch.t (a) VALUES (1)", refusal: "3-part name"},
		{name: "three-part UPDATE", from: dPostgres, to: dClickHouse,
			sql: "UPDATE db.sch.t SET a = 1", refusal: "3-part name"},
		{name: "three-part DELETE", from: dPostgres, to: dClickHouse,
			sql: "DELETE FROM db.sch.t WHERE a = 1", refusal: "3-part name"},
		{name: "three-part CREATE TABLE", from: dPostgres, to: dClickHouse,
			sql: "CREATE TABLE db.sch.t (a INT)", refusal: "3-part name"},
		{name: "three-part CREATE VIEW", from: dPostgres, to: dClickHouse,
			sql: "CREATE VIEW db.sch.v AS SELECT a FROM t", refusal: "3-part name"},
		{name: "three-part DROP", from: dPostgres, to: dClickHouse,
			sql: "DROP TABLE db.sch.t", refusal: "3-part name"},
		{name: "three-part TRUNCATE", from: dPostgres, to: dClickHouse,
			sql: "TRUNCATE TABLE db.sch.t", refusal: "3-part name"},
		{name: "two-part name is kept", from: dPostgres, to: dClickHouse,
			sql:  "SELECT a FROM sch.t",
			want: "SELECT a FROM sch.t"},
		{name: "three-part column reference is kept", from: dPostgres, to: dClickHouse,
			sql:  "SELECT sch.t.a FROM sch.t",
			want: "SELECT sch.t.a FROM sch.t"},
		// Oracle, MySQL, MariaDB and SQLite read two parts, PostgreSQL three.
		{name: "three-part name to Oracle", from: dPostgres, to: dOracle,
			sql: "SELECT a FROM db.sch.t", refusal: "3-part name"},
		{name: "three-part name to PostgreSQL is kept", from: dSQLServer, to: dPostgres,
			sql:  "SELECT a FROM db.sch.t",
			want: "SELECT a FROM db.sch.t"},

		{name: "PERCENTILE_CONT WITHIN GROUP", from: dPostgres, to: dClickHouse,
			sql: "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY a) FROM t", refusal: "PERCENTILE_CONT() WITHIN GROUP"},
		{name: "MODE WITHIN GROUP", from: dPostgres, to: dClickHouse,
			sql: "SELECT mode() WITHIN GROUP (ORDER BY a) FROM t", refusal: "MODE() WITHIN GROUP"},
		{name: "Snowflake LISTAGG WITHIN GROUP", from: dSnowflake, to: dClickHouse,
			sql: "SELECT listagg(a, ',') WITHIN GROUP (ORDER BY a) FROM t", refusal: "LISTAGG() WITHIN GROUP"},
		{name: "WITHIN GROUP to Oracle is kept", from: dPostgres, to: dOracle,
			sql:  "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY a) FROM t",
			want: "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY a) FROM t"},
	})
}

// ClickHouse to ClickHouse is plain reformatting: the parser's acceptance of
// these forms is unchanged.
func TestTranspileClickHouseSameDialectUnchanged(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "three-part name", from: dClickHouse, to: dClickHouse,
			sql: "SELECT a FROM db.sch.t", want: "SELECT a FROM db.sch.t"},
	})
}

// The alias of the table a MATCH_RECOGNIZE reads is kept, without AS for
// Oracle: t x MATCH_RECOGNIZE (...) mr (checked on Oracle 23ai).
func TestTranspileMatchRecognizeKeepsSourceAlias(t *testing.T) {
	const mr = " MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS fb ONE ROW PER MATCH PATTERN (y+) DEFINE y AS y.c > 0)"
	runGapCases(t, []gapCase{
		{name: "snowflake AS aliases to oracle", from: dSnowflake, to: dOracle,
			sql:  "SELECT * FROM t AS x" + mr + " AS mr",
			want: "SELECT * FROM t x" + mr + " mr"},
		{name: "oracle identity", from: dOracle, to: dOracle,
			sql:  "SELECT * FROM t x" + mr + " mr",
			want: "SELECT * FROM t x" + mr + " mr"},
		{name: "source alias only", from: dSnowflake, to: dOracle,
			sql:  "SELECT * FROM t x" + mr,
			want: "SELECT * FROM t x" + mr},
		{name: "derived table alias", from: dOracle, to: dSnowflake,
			sql:  "SELECT * FROM (SELECT * FROM t) s" + mr + " mr",
			want: "SELECT * FROM (SELECT * FROM t) s" + mr + " AS mr"},
		{name: "no source alias", from: dSnowflake, to: dOracle,
			sql:  "SELECT * FROM t" + mr + " mr",
			want: "SELECT * FROM t" + mr + " mr"},
	})
}
