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
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspileEngineSpellings pins the rewrites of forms the target reads
// only in its own spelling (#1149). The PostgreSQL and SQLite rows were run
// on PostgreSQL 16 and SQLite 3.55.
func TestTranspileEngineSpellings(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "interval of a column", from: dMySQL, to: dPostgres, sql: "SELECT a + INTERVAL b DAY FROM t", want: "SELECT a + (b) * INTERVAL '1 DAY' FROM t"},
		{name: "QUALIFY inside EXECUTE IMMEDIATE", from: dSnowflake, to: dMariaDB,
			sql:  "EXECUTE IMMEDIATE 'SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1'",
			want: "EXECUTE IMMEDIATE 'SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1'"},
		{name: "joined UPDATE", from: dMySQL, to: dPostgres, sql: "UPDATE a JOIN b ON a.i = b.i SET a.x = b.x", want: "UPDATE a SET x = b.x FROM b WHERE a.i = b.i"},
		{name: "DELETE USING to MySQL", from: dPostgres, to: dMySQL, sql: "DELETE FROM a USING b WHERE a.x = b.x", want: "DELETE a FROM a INNER JOIN b ON a.x = b.x"},
		{name: "DELETE USING to PostgreSQL", from: dMySQL, to: dPostgres, sql: "DELETE FROM t1 USING t1 JOIN t2 ON t1.id = t2.id", want: "DELETE FROM t1 USING t2 WHERE t1.id = t2.id"},
		{name: "independent lateral subquery", from: dPostgres, to: dSQLite,
			sql: "SELECT o.a FROM t CROSS JOIN LATERAL (SELECT 1 AS a) o", want: "SELECT o.a FROM t CROSS JOIN (SELECT 1 AS a) o"},
		{name: "interval number quoted", from: dMySQL, to: dPostgres,
			sql: "SELECT NOW() - INTERVAL 30 DAY", want: "SELECT NOW() - INTERVAL '30 DAY'"},
		{name: "negative interval quoted", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL -1 HOUR FROM t", want: "SELECT a + INTERVAL '-1 HOUR' FROM t"},
		{name: "quarter is three months", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL 1 QUARTER FROM t", want: "SELECT a + INTERVAL '3 MONTH' FROM t"},
		{name: "interval string unquoted", from: dPostgres, to: dMariaDB,
			sql: "SELECT now() - INTERVAL '30 days'", want: "SELECT DATE_SUB(now(), INTERVAL 30 DAY)"},
		{name: "interval string to ClickHouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT now() - INTERVAL '2 weeks'", want: "SELECT now() - INTERVAL 2 WEEK"},
		{name: "CURRENT_TIMESTAMP() to PostgreSQL", from: dSnowflake, to: dPostgres,
			sql: "SELECT CURRENT_TIMESTAMP(), CURRENT_DATE()", want: "SELECT CURRENT_TIMESTAMP, CURRENT_DATE"},
		{name: "CURRENT_TIMESTAMP() to SQLite", from: dMySQL, to: dSQLite,
			sql: "SELECT CURRENT_TIMESTAMP()", want: "SELECT CURRENT_TIMESTAMP"},
		{name: "SUBSTRING FROM FOR to SQLite", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(a FROM 2 FOR 3) FROM t", want: "SELECT SUBSTR(a, 2, 3) FROM t"},
		{name: "MySQL TRIM to SQLite", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(a AS CHAR)) FROM t", want: "SELECT TRIM(CAST(a AS CHAR), 'x') FROM t"},
		{name: "MariaDB TRIM to SQLite", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(TRAILING FROM CAST(a AS CHAR)) FROM t", want: "SELECT RTRIM(CAST(a AS CHAR)) FROM t"},
		{name: "ISNULL call to SQLite", from: dMySQL, to: dSQLite,
			sql: "SELECT ISNULL(a) + 1 FROM t", want: "SELECT (a IS NULL) + 1 FROM t"},
		{name: "JSON aggregates to PostgreSQL", from: dMySQL, to: dPostgres,
			sql: "SELECT JSON_OBJECTAGG(k, v), JSON_ARRAYAGG(v) FROM t", want: "SELECT JSONB_OBJECT_AGG(k, v), JSONB_AGG(v) FROM t"},
		{name: "SET target qualifier to PostgreSQL", from: dMySQL, to: dPostgres,
			sql: "UPDATE users u SET u.a = 1 WHERE u.id = 2", want: "UPDATE users u SET a = 1 WHERE u.id = 2"},
		{name: "SET tuple qualifier to SQLite", from: dOracle, to: dSQLite,
			sql: "UPDATE o x SET (x.a, x.b) = (SELECT 1, 2 FROM d)", want: "UPDATE o AS x SET (a, b) = (SELECT 1, 2 FROM d)"},
		{name: "REPLACE SET to SQLite", from: dMySQL, to: dSQLite,
			sql: "REPLACE t SET id = 1, v = 'x'", want: "REPLACE INTO t (id, v) VALUES (1, 'x')"},
		{name: "SQLite's own index null order", from: dPostgres, to: dSQLite,
			sql: "CREATE INDEX i ON o (s NULLS FIRST)", want: "CREATE INDEX i ON o (s)"},
		{name: "NOT MATCHED BY TARGET", from: dSQLServer, to: dPostgres,
			sql:  "MERGE INTO a USING b ON a.i = b.i WHEN NOT MATCHED BY TARGET THEN INSERT (i) VALUES (b.i);",
			want: "MERGE INTO a USING b ON a.i = b.i WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i)"},
		{name: "MERGE SET qualifier", from: dSQLServer, to: dPostgres,
			sql:  "MERGE INTO a AS t USING b ON t.i = b.i WHEN MATCHED THEN UPDATE SET t.x = b.x;",
			want: "MERGE INTO a t USING b ON t.i = b.i WHEN MATCHED THEN UPDATE SET x = b.x"},
	})
}

// TestTranspileEngineSyntaxRefusals pins the forms the target rejects and
// that have no exact spelling there (#1149): they used to be copied.
func TestTranspileEngineSyntaxRefusals(t *testing.T) {
	cases := []struct {
		from, to     keywords.SQLDialect
		sql, refusal string
	}{
		{dSQLite, dPostgres, "SELECT id, IIF(points < 0, NULL, points) FROM scores ORDER BY points DESC, id LIMIT 4 OFFSET 1", "CASE output"},
		{dSQLite, dPostgres, "SELECT (CASE WHEN a > 0 THEN 0 ELSE (t.a) END) FROM t ORDER BY (a)", "CASE output"},
		{dSQLite, dPostgres, "SELECT * FROM (SELECT IIF(x < 0, NULL, x) FROM t ORDER BY X LIMIT 1) AS s", "CASE output"},
		{dSQLite, dPostgres, "SELECT IIF(x < 0, NULL, CAST(x AS INTEGER)) FROM t ORDER BY x", "CASE output"},
		{dSQLite, dPostgres, "SELECT CAST(IIF(x < 0, NULL, x) AS INTEGER) FROM t ORDER BY x", "CASE output"},
		{dSQLite, dPostgres, "SELECT IIF(x < 0, NULL, IIF(x = 0, 0, x)) FROM t ORDER BY x", "CASE output"},
		{dSQLite, dPostgres, `SELECT CASE WHEN a IS NULL THEN '' ELSE a COLLATE "C" END FROM t ORDER BY a`, "CASE output"},
		// Session settings and utility statements.
		{dMySQL, dSQLServer, "SET FOREIGN_KEY_CHECKS = 0", "MySQL SET FOREIGN_KEY_CHECKS"},
		{dPostgres, dMySQL, "SET lock_timeout = 0", "PostgreSQL SET LOCK_TIMEOUT"},
		{dMySQL, dPostgres, "SHOW TABLES", "MySQL SHOW TABLES"},
		{dMySQL, dOracle, "DESCRIBE t", "DESCRIBE"},
		{dPostgres, dSQLServer, "EXPLAIN SELECT a FROM t", "EXPLAIN"},
		{dPostgres, dMySQL, "EXPLAIN ANALYZE UPDATE t SET x = 1", "PostgreSQL EXPLAIN ANALYZE"},
		{dMySQL, dPostgres, "GRANT SELECT ON app.* TO 'app'@'%'", "MySQL GRANT"},
		{dOracle, dPostgres, "GRANT CONNECT TO app", "Oracle GRANT"},
		{dPostgres, dSQLite, "GRANT SELECT ON t TO app", "GRANT"},
		{dOracle, dPostgres, "LOCK TABLE t IN SHARE UPDATE MODE", "Oracle LOCK"},
		{dPostgres, dMySQL, "CREATE EXTENSION IF NOT EXISTS citext", "PostgreSQL CREATE EXTENSION"},
		{dMySQL, dPostgres, "DROP EVENT ev", "MySQL DROP EVENT"},
		{dMySQL, dSQLServer, "CREATE DATABASE IF NOT EXISTS app", "CREATE DATABASE IF NOT EXISTS"},
		{dMariaDB, dPostgres, "CREATE OR REPLACE SEQUENCE s START WITH 1", "CREATE OR REPLACE SEQUENCE"},
		{dOracle, dPostgres, "CREATE SEQUENCE s START WITH 1 NOORDER", "NOORDER"},
		// SQL Server's ISNULL requires a replacement value.
		{dMySQL, dSQLServer, "SELECT ISNULL(v) + 2 * COALESCE(v, 0) FROM t", "one-argument ISNULL"},
		{dMariaDB, dSQLServer, "SELECT id FROM t WHERE isnull(v)", "one-argument ISNULL"},
		{dClickHouse, dSQLServer, "SELECT isNull(v) FROM t", "one-argument ISNULL"},
		// DDL.
		{dPostgres, dSQLServer, "CREATE OR REPLACE VIEW v AS SELECT a FROM t", "CREATE OR REPLACE VIEW"},
		{dMariaDB, dMySQL, "CREATE INDEX IF NOT EXISTS i ON o (t)", "CREATE INDEX IF NOT EXISTS"},
		{dSQLServer, dSQLite, "CREATE INDEX i ON dbo.o (a)", "CREATE INDEX ... ON schema.table"},
		{dPostgres, dSQLite, "CREATE INDEX i ON o (a NULLS LAST)", "NULLS FIRST | LAST in an index"},
		{dMySQL, dPostgres, "ALTER TABLE t ADD INDEX i (a)", "ALTER TABLE ADD INDEX"},
		{dPostgres, dSQLite, "ALTER TABLE t ADD COLUMN IF NOT EXISTS a INT", "ALTER TABLE ADD COLUMN IF NOT EXISTS"},
		{dPostgres, dSQLite, "ALTER TABLE t ALTER COLUMN a TYPE INT", "ALTER TABLE ALTER COLUMN"},
		{dPostgres, dSQLite, "ALTER TABLE t ADD COLUMN a INT, ADD COLUMN b INT", "ALTER TABLE with several actions"},
		{dPostgres, dOracle, "DROP TABLE a, b", "DROP of several objects"},
		{dOracle, dPostgres, "TRUNCATE TABLE s DROP STORAGE", "TRUNCATE ... DROP | REUSE STORAGE"},
		{dPostgres, dSQLite, "TRUNCATE TABLE s", "TRUNCATE TABLE"},
		// DML.
		{dPostgres, dMySQL, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED THEN DELETE", "MERGE"},
		{dMySQL, dSQLite, "INSERT INTO t (a, b) VALUES (1, DEFAULT)", "DEFAULT as a value"},
		{dPostgres, dSQLite, "INSERT INTO t (a) VALUES (1) ON CONFLICT ON CONSTRAINT c DO NOTHING", "ON CONFLICT ON CONSTRAINT"},
		{dPostgres, dMySQL, "INSERT INTO t (a) OVERRIDING SYSTEM VALUE VALUES (1)", "OVERRIDING"},
		{dOracle, dPostgres, "DELETE FROM (SELECT * FROM a) WHERE b = 1", "UPDATE or DELETE of a subquery"},
		// Queries.
		{dSQLServer, dMySQL, "SELECT Id FROM T TABLESAMPLE (10 PERCENT)", "TABLESAMPLE"},
		{dSQLServer, dSQLite, "SELECT a FROM t WHERE a > ALL (SELECT b FROM u)", "ANY / SOME / ALL (subquery)"},
		{dPostgres, dMySQL, "SELECT a FROM t WHERE 'x' = ANY(tags)", "ANY / ALL (array)"},
		{dPostgres, dSQLite, "SELECT a FROM t EXCEPT ALL SELECT a FROM u", "EXCEPT ALL"},
		{dPostgres, dSQLite, "SELECT id FROM (VALUES (1)) AS v(id)", "column names after a table alias"},
		{dMySQL, dSQLite, "SELECT TRIM(BOTH 'xy' FROM a) FROM t", "TRIM"},
		{dMySQL, dSQLite, "SELECT TRIM(BOTH 'x' FROM a) FROM t", "TRIM"},
		{dPostgres, dSQLite, "SELECT TRIM(BOTH 'x' FROM a) FROM t", "TRIM"},
		{dMySQL, dPostgres, "SELECT BINARY a FROM t", "BINARY expression"},
		{dMySQL, dPostgres, "SELECT DEFAULT(a) FROM t", "DEFAULT(column)"},
		{dPostgres, dMySQL, "SELECT a + INTERVAL '1 year 2 months' FROM t", "INTERVAL"},
		{dSQLServer, dPostgres, "SELECT TRY_CAST(a AS INT) FROM t", "TRY_CAST"},
		{dClickHouse, dPostgres, "SELECT any(a) FROM t", "ClickHouse any()"},
		{dOracle, dPostgres, "SELECT a FROM t FETCH FIRST 5 PERCENT ROWS ONLY", "FETCH ... PERCENT"},
		{dMariaDB, dPostgres, "SELECT a FROM t FOR UPDATE WAIT 5", "FOR UPDATE WAIT n"},
		{dPostgres, dSQLite, "SELECT auth.uid()", "schema-qualified function auth.uid"},
		{dSnowflake, dMySQL, "SELECT a FROM db.sch.t", "3-part name"},
	}
	gaps := make([]gapCase, 0, len(cases))
	for _, c := range cases {
		gaps = append(gaps, gapCase{name: string(c.from) + " to " + string(c.to) + " " + c.sql, from: c.from, to: c.to, sql: c.sql, refusal: c.refusal})
	}
	runGapCases(t, gaps)
}

// TestTranspileKeepsSharedForms guards against refusing too much: each form
// is next to a refused one and is read by the target as it is.
func TestTranspileKeepsSharedForms(t *testing.T) {
	cases := []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{dMySQL, dMariaDB, "SELECT ISNULL(v) FROM t"},
		{dSQLServer, dSQLServer, "SELECT ISNULL(v, 0) FROM t"},
		{dMySQL, dSQLServer, "SELECT dbo.ISNULL(v) FROM t"},
		{dMariaDB, dPostgres, "SET ROLE reporting"},
		{dOracle, dPostgres, "SET TRANSACTION READ ONLY"},
		{dMySQL, dPostgres, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"},
		{dMySQL, dPostgres, "EXPLAIN ANALYZE SELECT * FROM users"},
		{dMySQL, dClickHouse, "SHOW TABLES"},
		{dOracle, dPostgres, "GRANT ALL PRIVILEGES ON orders TO app_admin WITH GRANT OPTION"},
		{dOracle, dPostgres, "GRANT app_role TO app_user"},
		{dPostgres, dMySQL, "GRANT SELECT, INSERT ON orders TO app"},
		{dOracle, dPostgres, "LOCK TABLE orders IN EXCLUSIVE MODE NOWAIT"},
		{dSQLServer, dPostgres, "CREATE SEQUENCE s AS BIGINT START WITH 1000 INCREMENT BY 1"},
		{dPostgres, dSQLite, "ALTER TABLE users ALTER COLUMN name SET NOT NULL"},
		{dPostgres, dSQLite, "ALTER TABLE users ADD COLUMN a INTEGER"},
		{dPostgres, dOracle, "DROP TABLE IF EXISTS t"},
		{dSQLite, dPostgres, "CREATE INDEX IF NOT EXISTS i ON t (a)"},
		{dPostgres, dSQLite, "SELECT a FROM t UNION ALL SELECT a FROM u"},
		{dSnowflake, dPostgres, "DELETE FROM a USING b WHERE a.x = b.x"},
		{dMySQL, dMariaDB, "DELETE FROM t1 USING t1 INNER JOIN t2 ON t1.id = t2.id"},
		{dSQLServer, dPostgres, "SELECT a FROM db.sch.t"},
	}
	gaps := make([]gapCase, 0, len(cases))
	for _, c := range cases {
		gaps = append(gaps, gapCase{name: string(c.from) + " to " + string(c.to) + " " + c.sql, from: c.from, to: c.to, sql: c.sql, want: c.sql})
	}
	runGapCases(t, gaps)
}

// TestTranspileEngineRunFixes pins what running the translations on MySQL 8.4,
// MariaDB 11.8, PostgreSQL 17, SQL Server 2019 and 2022, ClickHouse 26.12 and
// Oracle 26ai showed to be wrong (#1149).
func TestTranspileEngineRunFixes(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "non-ASCII CASE name differs from sort key", from: dSQLite, to: dPostgres,
			sql:  `SELECT IIF("Å" < 0, NULL, "Å") FROM t ORDER BY "å"`,
			want: `SELECT CASE WHEN "Å" < 0 THEN NULL ELSE "Å" END FROM t ORDER BY "å" NULLS FIRST`},
		{name: "quoted alias differs from CASE name", from: dSQLite, to: dPostgres,
			sql:  `SELECT x AS "A b", IIF("a b" < 0, NULL, "a b") FROM t ORDER BY "A b"`,
			want: `SELECT x AS "A b", CASE WHEN "a b" < 0 THEN NULL ELSE "a b" END FROM t ORDER BY "A b" NULLS FIRST`},
		// Oracle's CURRENT_DATE has a time of day, so d = CURRENT_DATE finds
		// no row; SQL Server has no CURRENT_DATE.
		{name: "CURRENT_DATE() to Oracle", from: dSnowflake, to: dOracle,
			sql: "SELECT id FROM t WHERE d = CURRENT_DATE()", want: "SELECT id FROM t WHERE d = TRUNC(CURRENT_DATE)"},
		{name: "CURRENT_TIMESTAMP() to Oracle", from: dMySQL, to: dOracle,
			sql: "UPDATE t SET a = CURRENT_TIMESTAMP()", want: "UPDATE t SET a = CURRENT_TIMESTAMP"},
		{name: "CURRENT_DATE() to SQL Server", from: dMySQL, to: dSQLServer,
			sql: "SELECT id FROM t WHERE d = CURRENT_DATE()", want: "SELECT id FROM t WHERE d = CAST(GETDATE() AS DATE)"},
		{name: "CURRENT_DATE() minus days", from: dSnowflake, to: dSQLServer,
			sql: "SELECT CURRENT_DATE() - 1", want: "SELECT DATEADD(day, -1, CAST(GETDATE() AS DATE))"},
		{name: "CURRENT_DATE() plus days", from: dClickHouse, to: dMySQL,
			sql: "SELECT CURRENT_DATE() + 1", want: "SELECT DATE_ADD(CURRENT_DATE(), INTERVAL 1 DAY)"},
		// JSON_OBJECT_AGG and JSON_AGG, not the JSONB forms used for MySQL:
		// MariaDB keeps repeated keys, and JSONB would drop all but the last.
		{name: "MariaDB JSON aggregates", from: dMariaDB, to: dPostgres,
			sql: "SELECT JSON_OBJECTAGG(k, v), JSON_ARRAYAGG(v) FROM t", want: "SELECT JSON_OBJECT_AGG(k, v), JSON_AGG(v) FROM t"},
		// ORA-00969 without the parentheses.
		{name: "MERGE ON for Oracle", from: dSQLServer, to: dOracle,
			sql:  "MERGE INTO a USING b ON a.i = b.i AND a.j = b.j WHEN MATCHED THEN UPDATE SET x = b.x;",
			want: "MERGE INTO a USING b ON (a.i = b.i AND a.j = b.j) WHEN MATCHED THEN UPDATE SET x = b.x"},
		{name: "MERGE ON keeps its parentheses", from: dSQLServer, to: dOracle,
			sql:  "MERGE INTO a USING b ON (a.i = b.i) WHEN MATCHED THEN UPDATE SET x = b.x;",
			want: "MERGE INTO a USING b ON (a.i = b.i) WHEN MATCHED THEN UPDATE SET x = b.x"},
		{name: "MERGE conditions for Oracle", from: dPostgres, to: dOracle,
			sql:  "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x > 1 THEN UPDATE SET x = b.x WHEN NOT MATCHED AND b.x > 0 OR b.y = 2 THEN INSERT (i, x) VALUES (b.i, b.x)",
			want: "MERGE INTO a USING b ON (a.i = b.i) WHEN MATCHED THEN UPDATE SET x = b.x WHERE b.x > 1 WHEN NOT MATCHED THEN INSERT (i, x) VALUES (b.i, b.x) WHERE b.x > 0 OR b.y = 2"},
		{name: "MERGE DO NOTHING for Oracle", from: dPostgres, to: dOracle,
			sql:  "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED THEN DO NOTHING WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i)",
			want: "MERGE INTO a USING b ON (a.i = b.i) WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i)"},
		{name: "MERGE trailing DO NOTHING for SQL Server", from: dPostgres, to: dSQLServer,
			sql:  "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN DELETE WHEN MATCHED THEN DO NOTHING WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i)",
			want: "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN DELETE WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i);"},
		// These functions ignore the frame; the engines reject it.
		{name: "RANK frame for MariaDB", from: dMySQL, to: dMariaDB,
			sql:  "SELECT RANK() OVER (ORDER BY c ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM p",
			want: "SELECT RANK() OVER (ORDER BY c) FROM p"},
		{name: "ROW_NUMBER frame for MariaDB", from: dPostgres, to: dMariaDB,
			sql:  "SELECT ROW_NUMBER() OVER (PARTITION BY d ORDER BY c DESC NULLS LAST RANGE UNBOUNDED PRECEDING) FROM p",
			want: "SELECT ROW_NUMBER() OVER (PARTITION BY d ORDER BY c DESC) FROM p"},
		{name: "LAG frame for Oracle", from: dPostgres, to: dOracle,
			sql:  "SELECT LAG(a) OVER (ORDER BY c ROWS UNBOUNDED PRECEDING) FROM p",
			want: "SELECT LAG(a) OVER (ORDER BY c) FROM p"},
		{name: "NTILE frame for SQL Server", from: dSnowflake, to: dSQLServer,
			sql:  "SELECT NTILE(4) OVER (ORDER BY c DESC NULLS LAST ROWS UNBOUNDED PRECEDING) FROM p",
			want: "SELECT NTILE(4) OVER (ORDER BY c DESC) FROM p"},
		{name: "SUM keeps its frame", from: dMySQL, to: dMariaDB,
			sql:  "SELECT SUM(a) OVER (ORDER BY c ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM p",
			want: "SELECT SUM(a) OVER (ORDER BY c ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM p"},
		// A string base needs an explicit type.
		{name: "date string minus days", from: dMySQL, to: dPostgres,
			sql:     "SELECT id FROM t WHERE d > '2024-02-28' - INTERVAL 1 DAY",
			refusal: "CAST('...' AS DATE)"},
		{name: "date string plus hours", from: dMySQL, to: dPostgres,
			sql:     "SELECT INTERVAL 1 HOUR + '2024-02-28', '2024-02-28 10:00:00' - INTERVAL 1 DAY",
			refusal: "CAST('...' AS DATE)"},
		// A RANGE offset takes one sort key, and NULLs are outside the range.
		{name: "RANGE interval to MySQL", from: dPostgres, to: dMySQL,
			sql:  "SELECT SUM(a) OVER (ORDER BY c RANGE BETWEEN INTERVAL '1 day' PRECEDING AND CURRENT ROW) FROM p",
			want: "SELECT SUM(a) OVER (ORDER BY c RANGE BETWEEN INTERVAL 1 DAY PRECEDING AND CURRENT ROW) FROM p"},
		{name: "RANGE number to MariaDB", from: dPostgres, to: dMariaDB,
			sql:  "SELECT SUM(a) OVER (ORDER BY c DESC NULLS FIRST RANGE BETWEEN 5 PRECEDING AND 5 FOLLOWING) FROM p",
			want: "SELECT SUM(a) OVER (ORDER BY c DESC RANGE BETWEEN 5 PRECEDING AND 5 FOLLOWING) FROM p"},
		{name: "RANK ignores the frame", from: dPostgres, to: dMySQL,
			sql:  "SELECT RANK() OVER (ORDER BY c RANGE BETWEEN 1 PRECEDING AND CURRENT ROW) FROM p",
			want: "SELECT RANK() OVER (ORDER BY CASE WHEN c IS NULL THEN 1 ELSE 0 END, c) FROM p"},
		{name: "SEQUENCE AS BIGINT to MariaDB", from: dSQLServer, to: dMariaDB,
			sql: "CREATE SEQUENCE s AS BIGINT START WITH 1000 INCREMENT BY 1", want: "CREATE SEQUENCE s START WITH 1000 INCREMENT BY 1"},
		{name: "EXECUTE IMMEDIATE translates its statement", from: dSnowflake, to: dMariaDB,
			sql: "EXECUTE IMMEDIATE 'SELECT a::DATE FROM t WHERE b = ''x'''", want: "EXECUTE IMMEDIATE 'SELECT CAST(a AS DATE) FROM t WHERE b = ''x'''"},
	})
}

type statementCase struct {
	from, to keywords.SQLDialect
	sql      string
}

// TestTranspileSharedStatements pins statements two engines read the same way
// (#1149). They must stay as written.
func TestTranspileSharedStatements(t *testing.T) {
	const some = "SELECT * FROM t WHERE c = SOME (SELECT z FROM w)"
	for _, c := range []statementCase{
		{dMySQL, dMariaDB, some},
		{dMySQL, dSQLServer, some},
		{dMySQL, dOracle, some},
		{dMySQL, dClickHouse, some},
		{dMySQL, dPostgres, some},
		{dPostgres, dClickHouse, "SELECT * FROM u WHERE name SIMILAR TO '(a|b)%'"},
		{dMySQL, dClickHouse, "SHOW TABLES LIKE 'wp_options'"},
		{dMySQL, dClickHouse, "SHOW TABLES FROM app"},
		{dMySQL, dClickHouse, "SHOW FULL TABLES FROM app LIKE 'user%'"},
		{dMySQL, dClickHouse, "SHOW FULL COLUMNS FROM users"},
		{dMariaDB, dClickHouse, "SHOW INDEX FROM orders"},
		{dSnowflake, dClickHouse, "SHOW USERS"},
		{dClickHouse, dMariaDB, "SHOW TABLES FROM system LIKE 'query%'"},
		{dMySQL, dClickHouse, "EXPLAIN ANALYZE SELECT * FROM users"},
		{dMySQL, dClickHouse, "CREATE ROLE 'reporting'"},
		{dMySQL, dPostgres, "DROP ROLE a, b"},
		{dPostgres, dMySQL, "DROP ROLE IF EXISTS a, b"},
		{dClickHouse, dMySQL, "CREATE USER IF NOT EXISTS analyst IDENTIFIED WITH sha256_password BY 'secret'"},
		{dOracle, dMySQL, `ALTER USER app_user IDENTIFIED BY "N3wPass#2" ACCOUNT UNLOCK`},
		{dOracle, dMariaDB, "ALTER USER app_user ACCOUNT LOCK"},
		{dOracle, dSQLServer, "GRANT EXECUTE ON p TO app_user"},
		{dOracle, dSQLServer, "GRANT SELECT, INSERT ON t TO a, b"},
		{dOracle, dClickHouse, "GRANT ALL PRIVILEGES ON orders TO app_admin WITH GRANT OPTION"},
		{dMySQL, dClickHouse, "GRANT SELECT ON shop.* TO reporting"},
		{dPostgres, dMySQL, "GRANT SELECT ON TABLE t TO a, b WITH GRANT OPTION"},
		{dClickHouse, dMySQL, "REVOKE SELECT ON default.events FROM analyst"},
		{dClickHouse, dSQLServer, "REVOKE SELECT ON default.events FROM analyst"},
	} {
		if got, err := transpiler.Transpile(c.sql, c.from, c.to); err != nil || got != c.sql {
			t.Errorf("%s -> %s: got %q, %v; want %q", c.from, c.to, got, err, c.sql)
		}
	}
}

// TestTranspileSharedStatementLimits pins the neighbours of the shared forms
// that the target rejects or reads differently (#1149).
func TestTranspileSharedStatementLimits(t *testing.T) {
	for _, c := range []statementCase{
		{dMySQL, dSQLite, "SELECT * FROM t WHERE c = SOME (SELECT z FROM w)"},
		{dPostgres, dOracle, "SELECT * FROM t WHERE c = SOME (ARRAY[1, 2])"},
		{dClickHouse, dMySQL, "SHOW TABLES FROM system"},
		{dClickHouse, dMySQL, "SHOW TABLES FROM system LIKE 'q%'"},
		{dMySQL, dClickHouse, "SHOW FULL TABLES FROM app WHERE Table_type = 'VIEW'"},
		{dPostgres, dClickHouse, "EXPLAIN ANALYZE UPDATE t SET a = 1"},
		{dMySQL, dClickHouse, "CREATE ROLE 'reporting'@'%'"},
		{dMySQL, dOracle, "DROP ROLE a, b"},
		{dMySQL, dSQLServer, "DROP ROLE a, b"},
		{dClickHouse, dMariaDB, "CREATE USER a IDENTIFIED WITH sha256_password BY 's'"},
		{dOracle, dMySQL, `ALTER USER u IDENTIFIED BY "a\b"`},
		{dOracle, dMySQL, "ALTER USER u QUOTA 500M ON users"},
		{dOracle, dPostgres, "GRANT EXECUTE ON p TO u"},
		{dMySQL, dClickHouse, "GRANT SELECT ON *.* TO r"},
		{dMySQL, dPostgres, "GRANT SELECT ON shop.* TO r"},
		{dClickHouse, dMySQL, "GRANT SELECT ON my_db.* TO r"}, // _ is a wildcard in MySQL
		{dClickHouse, dMySQL, "GRANT SELECT ON default.* TO r"},
		{dClickHouse, dPostgres, "REVOKE SELECT ON default.events FROM r"},
		{dPostgres, dOracle, "GRANT SELECT ON TABLE t TO a"},
		{dPostgres, dMySQL, "GRANT SELECT ON a, b TO x"},
		{dSnowflake, dMySQL, "GRANT SELECT ON TABLE t TO ROLE x"},
		{dSQLServer, dMariaDB, "CREATE SEQUENCE s AS INT START WITH 1"},
		{dSnowflake, dMySQL, "EXECUTE IMMEDIATE 'SELECT 1'"},
		{dSnowflake, dMariaDB, "EXECUTE IMMEDIATE 'SELECT 1; SELECT 2'"},
		{dMySQL, dPostgres, "SELECT 'soon' + INTERVAL 1 DAY"},
		{dMySQL, dMariaDB, "SELECT SUM(a) OVER (ORDER BY c RANGE BETWEEN INTERVAL 7 DAY PRECEDING AND CURRENT ROW) FROM p"},
		{dPostgres, dSQLServer, "SELECT SUM(a) OVER (ORDER BY c RANGE BETWEEN 5 PRECEDING AND CURRENT ROW) FROM p"},
		{dPostgres, dMySQL, "SELECT SUM(a) OVER (ORDER BY c RANGE BETWEEN UNBOUNDED PRECEDING AND 1 FOLLOWING) FROM p"},
		{dPostgres, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN DELETE WHEN MATCHED THEN UPDATE SET x = b.x"},
		{dSQLServer, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED THEN DELETE;"},
		{dSnowflake, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN UPDATE SET x = 1 WHEN MATCHED THEN UPDATE SET x = 2"},
		{dPostgres, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN DO NOTHING WHEN MATCHED THEN UPDATE SET x = 2"},
		{dPostgres, dSQLServer, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED AND b.x = 1 THEN DO NOTHING WHEN MATCHED THEN DELETE"},
		{dPostgres, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN MATCHED THEN DO NOTHING"},
		{dPostgres, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN NOT MATCHED THEN INSERT DEFAULT VALUES"},
		{dPostgres, dOracle, "MERGE INTO a USING b ON a.i = b.i WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i) RETURNING a.i"},
		{dPostgres, dSQLServer, "MERGE INTO a USING b ON a.i = b.i WHEN NOT MATCHED THEN INSERT (i) VALUES (b.i) RETURNING a.i"},
		{dPostgres, dMySQL, "SELECT SUM(a) OVER w FROM p WINDOW w AS (ORDER BY c RANGE BETWEEN 1 PRECEDING AND CURRENT ROW)"},
	} {
		got, err := transpiler.Transpile(c.sql, c.from, c.to)
		var uc *transpiler.UnsupportedConstructError
		if !errors.As(err, &uc) {
			t.Errorf("%s -> %s %q: got %q, %v; want an *UnsupportedConstructError", c.from, c.to, c.sql, got, err)
		}
	}
}
