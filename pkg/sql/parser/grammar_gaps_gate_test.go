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

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestGrammarGapDialectGates pins the dialects that accept each form of the
// grammar gaps closed for #1048. Masks use the gateDialects column order
// (generic pg my ma ms or sl sf bq rs ch): '1' accepts, '.' rejects. main is
// the acceptance of origin/main before the change; want must keep every '1'
// of main and otherwise follows the engines: live PostgreSQL 17, MySQL 8.4,
// MariaDB 11.8, SQL Server (Azure SQL Edge), Oracle 23ai and ClickHouse 26.11,
// and the Redshift and BigQuery documentation.
var grammarGapRows = []struct {
	sql, main, want string
}{
	// PostgreSQL / Redshift: LIKE source_table mixed with column definitions, in any order.
	{`CREATE TABLE t2 (LIKE t1 INCLUDING ALL, extra INT)`, "...........", "11.......1."},
	{`CREATE TABLE t2 (LIKE t1, extra INT)`, "....11111.1", "11..1111111"},
	{`CREATE TABLE t2 (LIKE t1 INCLUDING DEFAULTS, a INT, LIKE t3 EXCLUDING ALL, b INT)`, "...........", "11.......1."},
	{`CREATE TABLE t2 (id INT, LIKE t1 INCLUDING DEFAULTS EXCLUDING CONSTRAINTS, z INT)`, "......1....", "11....1..1."},
	// PostgreSQL / Oracle XML publishing functions. Oracle also accepts a bare or quoted
	// name, EVALNAME, [NO]ENTITYESCAPING and XMLATTRIBUTES aliases without AS.
	{`SELECT xmlelement(name foo, xmlattributes(a AS b), 'x') FROM t`, "...........", "11...1....."},
	{`SELECT xmlelement(name "foo", 'x')`, "...........", "11...1....."},
	{`SELECT xmlelement(name foo)`, "...........", "11...1....."},
	{`SELECT xmlelement(name foo, xmlattributes('v' AS bar, a), xmlelement(name baz))`, "...........", "11...1....."},
	{`SELECT xmlforest(a, b AS c) FROM t`, "11111111111", "11111111111"},
	{`SELECT XMLELEMENT(foo, 'x') FROM dual`, "11111111111", "11111111111"},
	{`SELECT XMLELEMENT("foo", 'x') FROM dual`, "11111111111", "11111111111"},
	{`SELECT XMLELEMENT(EVALNAME 'foo', 'x') FROM dual`, ".1.........", ".1...1....."},
	{`SELECT XMLELEMENT(NOENTITYESCAPING foo, 'x') FROM dual`, "...........", ".....1....."},
	{`SELECT XMLELEMENT(foo, XMLATTRIBUTES(1 AS "b", 2 c), 'x') FROM dual`, "...........", ".....1....."},
	// Oracle MODEL clause.
	{`SELECT * FROM s MODEL DIMENSION BY (yr) MEASURES (sales) RULES (sales[2001] = 2)`, "...........", ".....1....."},
	{`SELECT country, yr, s FROM t MODEL PARTITION BY (country) DIMENSION BY (yr) MEASURES (sales s) RULES UPSERT (s[2001] = s[2000] * 1.1)`, "...........", ".....1....."},
	{`SELECT country, yr, s FROM t MODEL RETURN UPDATED ROWS PARTITION BY (country) DIMENSION BY (yr) MEASURES (sales s) RULES UPSERT ALL AUTOMATIC ORDER (s[2001] = s[2000] * 1.1, s[FOR yr FROM 2002 TO 2004 INCREMENT 1] = s[CV(yr) - 1])`, "....1......", "....11....."},
	{`SELECT yr, s FROM t MODEL IGNORE NAV DIMENSION BY (yr) MEASURES (sales s) RULES SEQUENTIAL ORDER ITERATE (3) UNTIL (s[1] > 10) (s[ANY] = s[CV()] + 1)`, "...........", ".....1....."},
	{`SELECT yr, s FROM t MODEL UNIQUE DIMENSION DIMENSION BY (yr) MEASURES (sales s, 0 x) RULES (x[yr > 2000] ORDER BY yr = s[CV()], s[2001] = PRESENTV(s[2000], 1, 0))`, "...........", ".....1....."},
	{`SELECT yr, s FROM t MODEL REFERENCE r ON (SELECT yr ry, sales rs FROM t) DIMENSION BY (ry) MEASURES (rs) MAIN m DIMENSION BY (yr) MEASURES (sales s) RULES (s[2001] = r.rs[2000])`, "...........", ".....1....."},
	{`SELECT yr, s FROM t WHERE yr > 0 MODEL DIMENSION BY (yr) MEASURES (sales s) RULES (s[2001] = 1) ORDER BY yr`, "...........", ".....1....."},
	// Oracle column options.
	{`CREATE TABLE t (a VARCHAR2(10) ENCRYPT)`, "...........", "1....1....."},
	{`CREATE TABLE t (a VARCHAR2(10) ENCRYPT USING 'AES256' NO SALT)`, "...........", "1....1....."},
	{`CREATE TABLE t (a VARCHAR2(10) ENCRYPT IDENTIFIED BY pw SALT NOT NULL)`, "...........", "1....1....."},
	{`CREATE TABLE t (a NUMBER DEFAULT ON NULL 0)`, ".....1.....", "1....1....."},
	{`CREATE TABLE t (a NUMBER DEFAULT ON NULL FOR INSERT AND UPDATE 0)`, "...........", "1....1....."},
	{`CREATE TABLE t (a NUMBER DEFAULT ON NULL FOR INSERT ONLY 0)`, "...........", "1....1....."},
	{`CREATE TABLE t (a NUMBER INVISIBLE, b NUMBER VISIBLE)`, "..11.1.....", "1.11.1....."},
	{`CREATE TABLE t (a NUMBER, b AS (a * 2))`, "11111111111", "11111111111"},
	{`CREATE TABLE t (a NUMBER, b NUMBER INVISIBLE GENERATED ALWAYS AS (a + 1) VIRTUAL)`, "..11.1.....", "1.11.1....."},
	{`CREATE TABLE t (a NUMBER GENERATED ALWAYS AS IDENTITY (START WITH 5 MAXVALUE 100 MINVALUE 1 CACHE 20 NOCYCLE ORDER) PRIMARY KEY)`, "11111111111", "11111111111"},
	{`CREATE TABLE t (a NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY)`, "11111111111", "11111111111"},
	// Redshift column attributes.
	{`CREATE TABLE t (a INT ENCODE ZSTD)`, "......1....", "1.....1..1."},
	{`CREATE TABLE t (a INT DISTKEY)`, "......1....", "1.....1..1."},
	{`CREATE TABLE t (a INT SORTKEY)`, "......1....", "1.....1..1."},
	{`CREATE TABLE t (a INT IDENTITY(1,1))`, "....1..1...", "1...1..1.1."},
	{`CREATE TABLE t (a INT IDENTITY PRIMARY KEY)`, "....1..1...", "1...1..1..."}, // Redshift needs IDENTITY(seed, step)
	{`CREATE TABLE t (a BIGINT IDENTITY(0, 1) NOT NULL ENCODE AZ64 DISTKEY SORTKEY)`, "...........", "1........1."},
	{`CREATE TABLE t (a INT IDENTITY(1,1) ENCODE AZ64) DISTSTYLE KEY DISTKEY(a) COMPOUND SORTKEY(a)`, "...........", "1........1."},
	{`CREATE TABLE t (a INT GENERATED BY DEFAULT AS IDENTITY(1,1) ENCODE AZ64)`, "...........", "1........1."},
	{`CREATE TABLE t (a VARCHAR(10) COLLATE CASE_INSENSITIVE ENCODE LZO NOT NULL)`, "...........", "1........1."},
	{`CREATE TABLE t (a INT ENCODE RAW, b VARCHAR(5) ENCODE BYTEDICT DISTKEY) SORTKEY(a)`, "...........", "1........1."},
	// MySQL / MariaDB character-set introducers before any string, hex or bit literal
	// (not before N'..' or a number).
	{`SELECT _binary 0x41`, "...........", "..11......."},
	{`SELECT _latin1 X'41'`, "...........", "..11......."},
	{`SELECT _latin1 x'41'`, "...........", "..11......."},
	{`SELECT _binary b'1'`, "...........", "..11......."},
	{`SELECT _utf8mb4 B'0100'`, "...........", "..11......."},
	{`SELECT _binary 0b101`, "...........", "..11......."},
	{`SELECT _utf8mb4 0x41 COLLATE utf8mb4_bin`, "...........", "..11......."},
	{`SELECT _binary X'4142' = _binary 'AB'`, "...........", "..11......."},
	{`SELECT _binary 'a' 'b'`, "..11.......", "..11......."},
	{`SELECT _utf8mb4'a' COLLATE utf8mb4_bin`, "..11.......", "..11......."},
	{`SELECT _utf8mb4 N'a'`, "...........", "..........."},
	{`SELECT _binary 65`, "...........", "..........."},
	// SQL Server temporal tables.
	{`ALTER TABLE dbo.t ADD PERIOD FOR SYSTEM_TIME (vf, vt)`, "1..1.......", "1..11......"},
	{`ALTER TABLE dbo.t DROP PERIOD FOR SYSTEM_TIME`, "1..1.......", "1..11......"},
	{`ALTER TABLE dbo.t ADD vf DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL CONSTRAINT df_vf DEFAULT SYSUTCDATETIME(), vt DATETIME2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL CONSTRAINT df_vt DEFAULT CONVERT(DATETIME2, '9999-12-31 23:59:59.9999999'), PERIOD FOR SYSTEM_TIME (vf, vt)`, "...........", "....1......"},
	{`ALTER TABLE dbo.t ADD a INT, PERIOD FOR SYSTEM_TIME (vf, vt)`, "...........", "....1......"},
	// PERIOD without FOR is a column name. Live SQL Server and MariaDB accept it;
	// v1.18.2 accepted it in SQL Server, and #1040 lost that before this change.
	{`CREATE TABLE t (a int, period int)`, "111..111111", "11111111111"},
	{`CREATE TABLE t (period varchar(10) NOT NULL)`, "111..111111", "11111111111"},
	{`ALTER TABLE t ADD period int`, "11111111111", "11111111111"},
	{`ALTER TABLE dbo.t SET (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.h, DATA_CONSISTENCY_CHECK = ON))`, "11..1..1.1.", "11..1..1.1."},
	// ClickHouse column matchers.
	{`SELECT * LIKE 'ab%' FROM t`, "...........", "..........1"},
	{`SELECT * ILIKE 'AB%' FROM t`, ".......1..1", ".......1..1"},
	{`SELECT t.* ILIKE 'AB%' FROM t AS t`, ".1.....1.11", ".1.....1.11"},
	{`SELECT t.* LIKE 'ab%' FROM t AS t`, "11111111111", "11111111111"},
	{`SELECT * EXCEPT STRICT (x) FROM t`, "...........", "..........1"},
	{`SELECT * EXCEPT ('^x') FROM t`, "...........", "..........1"},
	{`SELECT * REPLACE STRICT (abc + 1 AS abc) FROM t`, "...........", "..........1"},
	{`SELECT * APPLY toString FROM t`, "...........", "..........1"},
	{`SELECT * LIKE 'ab%' EXCEPT (abd) APPLY(toString) FROM t`, "...........", "..........1"},
	{`SELECT t.* APPLY(toString) FROM t AS t`, "..........1", "..........1"},
	{`SELECT * NOT LIKE 'ab%' FROM t`, "...........", "..........."},
	// GRANT / REVOKE (already accepted on main as kept-verbatim statements; pinned).
	{`GRANT SELECT ON t TO u`, "111111.1111", "111111.1111"},
	{`GRANT SELECT, INSERT ON TABLE t TO u WITH GRANT OPTION`, "111111.1111", "111111.1111"},
	{`GRANT SELECT (a, b), UPDATE (a) ON t TO u`, "111111.1111", "111111.1111"},
	{`GRANT ALL PRIVILEGES ON db.* TO 'u'@'%'`, "111111.1111", "111111.1111"},
	{`GRANT r1, r2 TO u WITH ADMIN OPTION`, "111111.1111", "111111.1111"},
	{`GRANT USAGE ON SCHEMA s TO r`, "111111.1111", "111111.1111"},
	{`GRANT SELECT ON ALL TABLES IN SCHEMA s TO r`, "111111.1111", "111111.1111"},
	{`GRANT EXECUTE ON FUNCTION f(int) TO r`, "111111.1111", "111111.1111"},
	{`GRANT SELECT ON OBJECT::dbo.t TO u`, "111111.1111", "111111.1111"},
	{`GRANT SELECT ON SCHEMA::Sales TO [ReportReader]`, "111111.1111", "111111.1111"},
	{`GRANT CREATE SESSION TO u`, "111111.1111", "111111.1111"},
	{`GRANT SELECT ANY TABLE TO u`, "111111.1111", "111111.1111"},
	{`GRANT USAGE ON WAREHOUSE w TO ROLE r`, "111111.1111", "111111.1111"},
	{`GRANT ROLE r TO USER u`, "111111.1111", "111111.1111"},
	{"GRANT `roles/bigquery.dataViewer` ON TABLE d.t TO 'user:a@b.com'", "111111.1111", "111111.1111"},
	{`GRANT PROXY ON 'a'@'%' TO 'b'@'%'`, "111111.1111", "111111.1111"},
	{`GRANT SELECT ON analytics.* TO analyst`, "111111.1111", "111111.1111"},
	{`REVOKE GRANT OPTION FOR SELECT ON t FROM u CASCADE`, "111111.1111", "111111.1111"},
	// MySQL / MariaDB events.
	{`CREATE EVENT e ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 HOUR DO UPDATE t SET a = 1`, "11111111111", "11111111111"},
	{`CREATE EVENT IF NOT EXISTS e ON SCHEDULE EVERY 1 DAY STARTS '2026-01-01 00:00:00' ENDS '2027-01-01' ON COMPLETION PRESERVE ENABLE COMMENT 'x' DO DELETE FROM t`, "11111111111", "11111111111"},
	{`CREATE DEFINER = CURRENT_USER EVENT e ON SCHEDULE EVERY 2 HOUR ON COMPLETION NOT PRESERVE DISABLE ON SLAVE DO BEGIN DELETE FROM t; INSERT INTO t VALUES (1); END`, "11111111111", "11111111111"},
	{`CREATE DEFINER = 'u'@'%' EVENT e ON SCHEDULE EVERY '1:30' HOUR_MINUTE STARTS CURRENT_TIMESTAMP + INTERVAL 1 DAY DISABLE ON REPLICA DO SELECT 1`, "11111111111", "11111111111"},
	{`ALTER EVENT e ON SCHEDULE EVERY 2 DAY RENAME TO e2 ENABLE`, "1.11.......", "1.11......."},
	{`ALTER DEFINER = CURRENT_USER EVENT e ON COMPLETION PRESERVE COMMENT 'c' DO SELECT 2`, "...........", "1.11......."},
	{`DROP EVENT IF EXISTS e`, "11111111111", "11111111111"},
	// TIME_FORMAT parses as a plain function.
	{`SELECT TIME_FORMAT('10:00:00', '%H')`, "11111111111", "11111111111"},
	// BigQuery (GoogleSQL query syntax). Pipe syntax (|>) is a separate syntax and stays
	// rejected.
	{`SELECT AS STRUCT 1 AS a, 2 AS b`, "...........", "........1.."},
	{`SELECT AS VALUE STRUCT(1 AS a)`, "...........", "........1.."},
	{`SELECT ARRAY(SELECT AS STRUCT a, b FROM t)`, "...........", "........1.."},
	{`SELECT ARRAY_AGG(x IGNORE NULLS) FROM t`, "...........", "........1.."},
	{`SELECT ARRAY_AGG(x RESPECT NULLS) FROM t`, "...........", "........1.."},
	{`SELECT ARRAY_AGG(x ORDER BY y LIMIT 10) FROM t`, "...........", "........1.."},
	{`SELECT ARRAY_AGG(DISTINCT x IGNORE NULLS ORDER BY y DESC LIMIT 3) FROM t`, "...........", "........1.."},
	{`SELECT STRING_AGG(x, ',' ORDER BY x LIMIT 2) FROM t`, "...........", "........1.."},
	{`SELECT ANY_VALUE(x HAVING MAX y) FROM t`, "...........", "........1.."},
	{`SELECT * FROM my-project.d.t`, "...........", "........1.."},
	{`SELECT * FROM my-dashed-project.d.t AS x`, "...........", "........1.."},
	{`SELECT * FROM my-table`, "...........", "........1.."},
	{`SELECT * FROM a - b`, "...........", "..........."},
	// The dashed path is a BigQuery object path wherever a name keeps its
	// delimiters: DDL and DML names, index tables and REFERENCES.
	{`DROP TABLE my-project.d.t`, "...........", "........1.."},
	{`DROP VIEW IF EXISTS my-project.d.v`, "...........", "........1.."},
	{`CREATE VIEW my-project.d.v AS SELECT 1 AS a`, "...........", "........1.."},
	{`CREATE OR REPLACE VIEW my-project.d.v AS SELECT 1 AS a`, "...........", "........1.."},
	{`CREATE MATERIALIZED VIEW my-project.d.mv AS SELECT 1 AS a`, "...........", "........1.."},
	{`TRUNCATE TABLE my-project.d.t`, "...........", "........1.."},
	{`ALTER TABLE my-project.d.t ADD COLUMN x INT64`, "...........", "........1.."},
	{`ALTER TABLE my-project.d.t RENAME TO t9`, "...........", "........1.."},
	{`CREATE TABLE my-project.d.t3 LIKE my-project.d.t`, "...........", "........1.."},
	{`CREATE TABLE d.t2 (a INT64 REFERENCES my-project.d.t (a))`, "...........", "........1.."},
	{`DROP TABLE a - b`, "...........", "..........."},
	{`TRUNCATE TABLE a -b`, "...........", "..........."},
	{`DELETE t WHERE a = 1`, "....11.....", "....11..1.."},
	{`DELETE d.t WHERE TRUE`, "....11.....", "....11..1.."},
	{`INSERT t (a) VALUES (1)`, "..111......", "..111...1.."},
	{`INSERT d.t (a) SELECT 1`, "..111......", "..111...1.."},
	{`SELECT * FROM t FOR SYSTEM_TIME AS OF TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)`, "...11......", "...11...1.."},
	{"SELECT * FROM `d.t` FOR SYSTEM_TIME AS OF '2017-01-01 10:00:00-07:00' AS x", "...11......", "...11...1.."},
	{`MERGE t USING s ON t.a = s.a WHEN NOT MATCHED THEN INSERT ROW`, "...........", "........1.."},
	{"SELECT * FROM ML.PREDICT(MODEL `p.d.m`, (SELECT 1 AS x))", "...........", "........1.."},
	{`SELECT * FROM ML.PREDICT(MODEL d.m, TABLE d.t)`, "...........", "........1.."},
	{`SELECT CAST(a AS STRING FORMAT 'YYYY') FROM t`, "...........", "........1.."},
	{`SELECT SAFE.SUBSTR('a', 1)`, "11111111111", "11111111111"},
	{`SELECT x, off FROM UNNEST([1, 2]) AS x WITH OFFSET AS off`, "........1..", "........1.."},
	{`SELECT * FROM t |> WHERE a > 1`, "...........", "..........."},

	// MariaDB blocks: BEGIN NOT ATOMIC (default mode) and the sql_mode=ORACLE
	// anonymous blocks, with or without a leading DECLARE section.
	{`BEGIN NOT ATOMIC SELECT 1; SELECT 2; END`, "....11.....", "...111....."},
	{`BEGIN NOT ATOMIC DECLARE x INT DEFAULT 1; SET x = x + 1; SELECT x; END`, "....11.....", "...111....."},
	{`BEGIN NOT ATOMIC IF 1 THEN SELECT 1; END IF; END`, "...........", "...1......."},
	{`BEGIN NULL; END`, "....11.....", "...111....."},
	{`DECLARE x NUMBER := 1; BEGIN x := x + 1; SELECT x FROM dual; END`, "....11.....", "...111....."},
	{`DECLARE CURSOR c IS SELECT 1 FROM dual; BEGIN FOR r IN c LOOP NULL; END LOOP; END`, ".....1.....", "...1.1....."},
	{`DECLARE x NUMBER := 0; BEGIN WHILE x < 3 LOOP x := x + 1; END LOOP; IF x > 2 THEN SELECT 1; ELSIF x > 1 THEN NULL; END IF; EXCEPTION WHEN OTHERS THEN NULL; END`, ".....1.....", "...1.1....."},
	{`CREATE OR REPLACE TRIGGER trg AFTER UPDATE ON o FOR EACH ROW DECLARE v VARCHAR2(30) := 'x'; BEGIN INSERT INTO a VALUES (:NEW.id, v); END`, "....11.....", "...111....."},
	// sql_mode=ORACLE labels inside a block (live MariaDB accepts them).
	{`BEGIN <<l>> NULL; END`, "....11.....", "...111....."},
	{`BEGIN <<l>> LOOP EXIT l; END LOOP l; END`, ".....1.....", "...1.1....."},
	{`DECLARE x INT := 0; BEGIN <<l>> WHILE x < 2 LOOP x := x + 1; END LOOP l; END`, ".....1.....", "...1.1....."},
	{`BEGIN NULL; <<l>> NULL; END`, "....11.....", "...111....."},
	{`DECLARE x INT`, "11..11.111.", "11..11.111."},           // no block: still rejected in MariaDB
	{`BEGIN TRY SELECT 1; END`, "....11.....", "....11....."}, // MariaDB rejects BEGIN TRY (engine 1064)
	{`BEGIN TRANSACTION`, "11..1111111", "11..1111111"},
	{`BEGIN WORK`, "111111.1.1.", "111111.1.1."},

	// MySQL / MariaDB ALTER with view and event options before the object word.
	{`ALTER ALGORITHM = MERGE VIEW v AS SELECT 1`, "...........", "1.11......."},
	{`ALTER ALGORITHM = MERGE DEFINER = CURRENT_USER SQL SECURITY INVOKER VIEW v AS SELECT 1`, "...........", "1.11......."},
	{`ALTER SQL SECURITY DEFINER VIEW v AS SELECT 1`, "...........", "1.11......."},
	{`ALTER SQL SECURITY INVOKER EVENT e DO SELECT 1`, "...........", "..........."}, // engines reject it
	{`ALTER DEFINER = 'u'@'%' EVENT e DO BEGIN SELECT 1; SELECT 2; END`, "...........", "1.11......."},

	// Introducer with adjacent strings; TIME_FORMAT stays a plain call.
	{`SELECT _binary 'a' 'b' 'c'`, "...........", "..11......."},
	{`SELECT TIME_FORMAT('10:00:00', '%H') AS t`, "11111111111", "11111111111"},
}

// GrammarGapForms lists each grammar-gap row with the dialects that accept
// it, for the round-trip test in the external parser_test package.
func GrammarGapForms() map[string][]keywords.SQLDialect {
	out := make(map[string][]keywords.SQLDialect, len(grammarGapRows))
	for _, r := range grammarGapRows {
		for i, d := range gateDialects {
			if r.want[i] == '1' {
				out[r.sql] = append(out[r.sql], d)
			}
		}
	}
	return out
}

func TestGrammarGapDialectGates(t *testing.T) {
	for _, tc := range grammarGapRows {
		t.Run(tc.sql, func(t *testing.T) {
			if len(tc.main) != len(gateDialects) || len(tc.want) != len(gateDialects) {
				t.Fatalf("mask length: main %q want %q", tc.main, tc.want)
			}
			got := make([]byte, len(gateDialects))
			for i, d := range gateDialects {
				if tc.main[i] == '1' && tc.want[i] != '1' {
					t.Errorf("%s: want rejects a form origin/main accepted", d)
				}
				got[i] = '.'
				tree, err := ParseWithDialect(tc.sql, d)
				if err == nil {
					got[i] = '1'
					ast.ReleaseAST(tree)
				}
			}
			if string(got) != tc.want {
				t.Errorf("accepted in %s, want %s (generic pg my ma ms or sl sf bq rs ch)", got, tc.want)
			}
		})
	}
}
