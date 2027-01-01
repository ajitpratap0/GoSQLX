// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDialectCoverageCompactRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectClickHouse, "ALTER TABLE mv MODIFY QUERY SELECT a, b FROM t SETTINGS max_threads = 2, max_block_size = 100"},
		{keywords.DialectClickHouse, "SELECT * APPLY quantile(0.9) FROM t"},
		{keywords.DialectClickHouse, `CREATE TABLE t (s String, INDEX ix s TYPE text(tokenizer = splitByString([ '\\' ])) GRANULARITY 1) ENGINE=MergeTree ORDER BY s`},
		{keywords.DialectBigQuery, "SELECT offset AS offset, values AS values FROM t"},
		{keywords.DialectBigQuery, "SELECT offset, values, a[OFFSET(0)] FROM t LIMIT 1 OFFSET 2"},
		{keywords.DialectBigQuery, "SELECT ds.offset(x), ds.values(x) FROM t"},
		{keywords.DialectClickHouse, "SELECT all AS all, interval AS interval, key AS key FROM t"},
		{keywords.DialectClickHouse, "SELECT key(x), interval + 1, INTERVAL 1 DAY FROM t"},
		{keywords.DialectClickHouse, "SELECT db.all(x), db.interval(x), db.key(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT start AS start, window AS window FROM t"},
		{keywords.DialectSQLServer, "SELECT start(x), window(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT dbo.start(x), dbo.window(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT * FROM t AS start WITH (NOLOCK) INNER JOIN u AS window WITH (NOLOCK) ON start.id = window.id"},
		{keywords.DialectMySQL, "SELECT CHAR(n USING utf8mb4), COUNT(DISTINCT a, b) FROM t"},
		{keywords.DialectMariaDB, "SELECT CHAR(n USING utf8mb4), COUNT(DISTINCT a, b) FROM t"},
		{keywords.DialectPostgreSQL, "SELECT j.id FROM (a INNER JOIN b USING (id)) AS j WHERE j.id = 1"},
		{keywords.DialectSQLite, "SELECT j.id FROM (a INNER JOIN b USING (id)) AS j WHERE j.id = 1"},
		{keywords.DialectSQLServer, "SELECT id FROM db..t"},
		{keywords.DialectSQLServer, "TRUNCATE TABLE db..t"},
		{keywords.DialectSQLServer, "DROP TABLE db..t"},
		{keywords.DialectSQLServer, "CREATE TABLE db..t (id INT)"},
		{keywords.DialectSQLServer, "CREATE INDEX ix ON db..t (id)"},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			style := ast.CompactStyle()
			style.Dialect = string(tc.dialect)
			style.SourceDialect = style.Dialect
			if got := formatWithDialect(t, tc.sql, tc.dialect, style); got != tc.sql {
				t.Errorf("got %q, want %q", got, tc.sql)
			}
		})
	}
}

// TestDialectCoverageKeepsNames checks names and clauses that a second parse
// has to read the same way. An empty want means the input comes back as is.
func TestDialectCoverageKeepsNames(t *testing.T) {
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectClickHouse, "SELECT 1 UNION ALL (SELECT 2 SETTINGS max_threads=2) FORMAT Null SETTINGS max_block_size=123", "SELECT 1 UNION ALL (SELECT 2 SETTINGS max_threads = 2) SETTINGS max_block_size = 123 FORMAT Null"},
		{keywords.DialectSnowflake, "INSERT INTO dest SELECT s.$1:from FROM @stage/incoming/ AS s", "INSERT INTO dest SELECT s.$1:from FROM @stage/incoming/ s"},
		{keywords.DialectClickHouse, "CREATE VIEW v AS SELECT a FROM t ORDER BY a WITH FILL STALENESS 3", ""},
		{keywords.DialectSnowflake, "CREATE VIEW v AS SELECT * FROM t PIVOT (SUM(a) FOR t.b IN (ANY ORDER BY b DESC NULLS LAST))", ""},
		{keywords.DialectSnowflake, "SELECT {rename.*} FROM rename", ""},
		{keywords.DialectOracle, "SELECT * FROM t PIVOT (SUM(b) FOR \"Mi.c\" IN ('x' AS \"Mi.x\"))", ""},
		{keywords.DialectSnowflake, "SELECT * FROM t UNPIVOT (v FOR \"Mi.c\" IN (\"Mi.x\", y))", ""},
		{keywords.DialectSQLServer, "COPY INTO dbo.[Mi.t] (a DEFAULT 0 1, [Mi.b] 2) FROM 'https://x/a.csv'", ""},
		{keywords.DialectBigQuery, "CREATE FUNCTION d.f(x INT64) RETURNS INT64 LANGUAGE python WITH CONNECTION `my-p.us.c` OPTIONS (entry_point = 'f', runtime_version = 'python-3.11') AS r'x'", ""},
		{keywords.DialectBigQuery, "CREATE OR REPLACE PROCEDURE d.p(x INT64) OPTIONS (engine='SPARK', main_file_uri='gs://a') LANGUAGE PYTHON", ""},
		{keywords.DialectBigQuery, "CREATE PROCEDURE d.p() WITH CONNECTION c OPTIONS (engine='SPARK') LANGUAGE PYTHON AS r'x'", ""},
		{keywords.DialectBigQuery, "SELECT `Mi.x`.`a\\\\b` FROM t AS `Mi.x`", "SELECT `Mi.x`.`a\\\\b` FROM t `Mi.x`"},
		{keywords.DialectClickHouse, "DROP DATABASE IF EXISTS v ON CLUSTER 'prod.eu' SYNC SETTINGS max_threads=1", `DROP DATABASE IF EXISTS v ON CLUSTER "prod.eu" SYNC SETTINGS max_threads = 1`},
		{keywords.DialectSnowflake, `SELECT "Mo.del"!PREDICT(INPUT_DATA => {*}) FROM t`, ""},
		{keywords.DialectBigQuery, "DECLARE a DEFAULT (SELECT values.id FROM t LIMIT 1)", ""},
		{keywords.DialectBigQuery, "CREATE TEMP FUNCTION f(x ANY TYPE) AS (x[OFFSET(0)].`a b`)", ""},
		{keywords.DialectSnowflake, `SELECT {* EXCLUDE ("@a/b")} FROM t`, ""},
		{keywords.DialectClickHouse, `SELECT * EXCEPT ("@a/b") APPLY(sum) FROM t`, `SELECT * EXCEPT ("@a/b") APPLY (sum) FROM t`},
		{keywords.DialectSnowflake, `SELECT IDENTIFIER(:func)("a.b" => 1)`, ""},
		{keywords.DialectClickHouse, "ALTER TABLE t MODIFY SETTING `custom.name` = 1 SETTINGS max_threads = 1", `ALTER TABLE t MODIFY SETTING "custom.name" = 1 SETTINGS max_threads = 1`},
		{keywords.DialectClickHouse, "SELECT 1 AS interval, interval + 1", ""},
		{keywords.DialectClickHouse, "SELECT 1 AS interval, interval + 1;", "SELECT 1 AS interval, interval + 1"},
		{keywords.DialectClickHouse, "ALTER TABLE t ADD PROJECTION p (SELECT a ORDER BY a) PARALLEL WITH DROP TABLE b", ""},
		{keywords.DialectClickHouse, "ALTER TABLE t MODIFY SETTING max_parts_in_total = 2000, ADD COLUMN y UInt64 SETTINGS max_threads = 1", ""},
		{keywords.DialectBigQuery, "BEGIN SELECT 1; EXCEPTION WHEN ERROR THEN SELECT @@error.stack_trace[OFFSET(0)].line; END", ""},
		{keywords.DialectSnowflake, "ALTER TABLE t ADD COLUMN /*label*/ if INT", "ALTER TABLE t ADD COLUMN if INT"},
		{keywords.DialectBigQuery, "DECLARE offset INT64 DEFAULT 1", ""},
		{keywords.DialectBigQuery, "DECLARE arr ARRAY<RANGE<DATE>>", ""},
		{keywords.DialectBigQuery, "CREATE FUNCTION ds.f(x FLOAT64) RETURNS FLOAT64 LANGUAGE js AS 'return ' /*body*/ 'x;'", "CREATE FUNCTION ds.f(x FLOAT64) RETURNS FLOAT64 LANGUAGE js AS 'return ' 'x;'"},
		{keywords.DialectBigQuery, "FOR r IN ((SELECT 1 AS a UNION ALL SELECT 2 AS a) ORDER BY a) DO SELECT r.a; END FOR", ""},
		{keywords.DialectOracle, "SELECT first.a FROM first WHERE over.b = merge.c", ""},
		{keywords.DialectMySQL, "SELECT hash.a FROM hash", ""},
		{keywords.DialectRedshift, `ALTER TABLE t ALTER DISTKEY "reset"`, ""},
		{keywords.DialectPostgreSQL, "SELECT a^@b FROM t", "SELECT a ^@ b FROM t"},
		{keywords.DialectDuckDB, `SELECT * FROM f("a.b" = true)`, ""},
		{keywords.DialectPostgreSQL, `SELECT * FROM JSON_TABLE(d, '$' COLUMNS ("nested" int)) jt`, ""},
		{keywords.DialectPostgreSQL, "SELECT x OPERATOR(key.+) y FROM t", ""},
		{keywords.DialectDuckDB, "SELECT * FROM a, (b JOIN c USING (id))", "SELECT * FROM a, (b INNER JOIN c USING (id))"},
		{keywords.DialectSQLite, "SELECT * FROM a, (b JOIN c USING (id))", "SELECT * FROM a, (b INNER JOIN c USING (id))"},
		{keywords.DialectPostgreSQL, "SELECT * FROM a, (b JOIN c USING (id))", "SELECT * FROM a, (b INNER JOIN c USING (id))"},
		{keywords.DialectSnowflake, `SELECT rename."Ab" FROM rename`, ""},
		{keywords.DialectSnowflake, `SELECT rename."Ab", rename.b.c FROM rename`, ""},
		{keywords.DialectOracle, `SELECT first."Ab" FROM first`, ""},
		{keywords.DialectOracle, `SELECT x.first."Ab" FROM first`, ""},
		{keywords.DialectOracle, "SELECT t.first, first.hash FROM first", ""},
		{keywords.DialectOracle, "SELECT first.a.b(1), first.* FROM first", ""},
		{keywords.DialectOracle, "UPDATE first SET first.a = 1 WHERE first.b = 1", ""},
		{keywords.DialectMySQL, "SELECT hash.a, hash.`select` FROM hash", ""},
		{keywords.DialectMySQL, "SELECT hash.* FROM hash", ""},
		{keywords.DialectSnowflake, `SELECT * EXCLUDE ("@a", "a.b", "X") FROM t`, `SELECT * EXCLUDE ("@a", "a.b", X) FROM t`},
		{keywords.DialectClickHouse, "SELECT * EXCEPT (\"@a/b\", `c.d`, e.f) APPLY(sum) FROM t", "SELECT * EXCEPT (\"@a/b\", `c.d`, e.f) APPLY (sum) FROM t"},
		{keywords.DialectSQLite, `SELECT some.x, over."A b" FROM some`, ""},
		{keywords.DialectPostgreSQL, `SELECT hash.a, hash."Select", "hash".b FROM hash`, ""},
		{keywords.DialectBigQuery, "SELECT `a\\\\b` FROM t", ""},
		{keywords.DialectBigQuery, "SELECT `c`.`a\\\\b` FROM t", "SELECT c.`a\\\\b` FROM t"},
		{keywords.DialectBigQuery, "SELECT `c d`.`a\\\\b` FROM t", ""},
		{keywords.DialectBigQuery, "SELECT c.`a\\\\b`, `a\\\\b`.c, `a\\\\b`.`c d` FROM t", ""},
		{keywords.DialectBigQuery, "SELECT `c.d`.`a\\\\b` FROM t", ""},
		{keywords.DialectBigQuery, "SELECT `c.d`.a.`a\\\\b` FROM t", ""},
		{keywords.DialectClickHouse, "CREATE TABLE t (a Int32) ENGINE = MergeTree ORDER BY a SETTINGS `a.b` = 1", `CREATE TABLE t (a Int32) ENGINE=MergeTree ORDER BY a SETTINGS "a.b" = 1`},
		{keywords.DialectClickHouse, "CREATE TABLE t ON CLUSTER 'prod.eu' (a Int32) ENGINE = MergeTree ORDER BY a", `CREATE TABLE t ON CLUSTER "prod.eu" (a Int32) ENGINE=MergeTree ORDER BY a`},
		{keywords.DialectClickHouse, "SELECT 1 SETTINGS `a.b` = 1", "SELECT 1 SETTINGS \"a.b\" = 1"},
		{keywords.DialectClickHouse, "CREATE TABLE t ON CLUSTER '{cluster}' (a Int32) ENGINE = MergeTree ORDER BY a", `CREATE TABLE t ON CLUSTER "{cluster}" (a Int32) ENGINE=MergeTree ORDER BY a`},
		{keywords.DialectSnowflake, `SELECT "Mo.del"!PREDICT(a), "a.b"."C"!PREDICT(a), m!PREDICT(a), db.m!PREDICT(a) FROM t`, `SELECT "Mo.del"!PREDICT(a), "a.b".C!PREDICT(a), m!PREDICT(a), db.m!PREDICT(a) FROM t`},
		{keywords.DialectBigQuery, "SELECT x[OFFSET(0)].`a\\\\b`.c, x[OFFSET(0)].`c` FROM t", "SELECT x[OFFSET(0)].`a\\\\b`.c, x[OFFSET(0)].c FROM t"},
		{keywords.DialectBigQuery, "BEGIN DECLARE offset INT64; SET offset = 2; SELECT offset; END", ""},
		{keywords.DialectSnowflake, "ALTER TABLE t ADD COLUMN IF NOT EXISTS a INT, b INT", ""},
		{keywords.DialectOracle, `SELECT x.first."Ab", x.first.b FROM t`, ""},
		// The generic dialect keeps the statements of a single engine as text.
		{keywords.DialectGeneric, "EXECUTE AS USER = 'bob'", ""},
		{keywords.DialectGeneric, "ALTER USER MAPPING FOR CURRENT_USER SERVER s OPTIONS (SET a 'b', DROP c)", ""},
		{keywords.DialectGeneric, "CREATE FUNCTION d.f(x INT64) RETURNS INT64 AS (x + 1)", ""},
		{keywords.DialectGeneric, "CREATE TEMP FUNCTION f(x INT64) RETURNS INT64 LANGUAGE js AS 'return x;'", ""},
		{keywords.DialectGeneric, "CREATE PROCEDURE p(x INT64) BEGIN SELECT x; END", ""},
		{keywords.DialectGeneric, "CREATE MODEL m FROM t TARGET y FUNCTION f IAM_ROLE default", ""},
		{keywords.DialectGeneric, "TABLE t ORDER BY a LIMIT 1 INTO OUTFILE '/tmp/a.txt'", ""},
		{keywords.DialectGeneric, "ALTER TABLE t ALTER COLUMN c ADD MASKED WITH (FUNCTION = 'default()')", ""},
	} {
		want := tc.want
		if want == "" {
			want = tc.sql
		}
		style := ast.CompactStyle()
		style.Dialect = string(tc.dialect)
		style.SourceDialect = style.Dialect
		got := formatWithDialect(t, tc.sql, tc.dialect, style)
		if got != want {
			t.Errorf("%s %s: got %q, want %q", tc.dialect, tc.sql, got, want)
			continue
		}
		if again := formatWithDialect(t, got, tc.dialect, style); again != got {
			t.Errorf("%s %s: formatting twice gives %q", tc.dialect, got, again)
		}
	}
}
