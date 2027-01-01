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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// uncheckedKinds parses sql, which must be valid, and returns the kinds of
// its unchecked statements.
func uncheckedKinds(t *testing.T, dialect, sql string) []string {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		t.Fatalf("%s: tokenize %q: %v", dialect, sql, err)
	}
	tree, err := NewParser(WithDialect(dialect)).ParseFromModelTokens(tokens)
	if err != nil {
		t.Errorf("%s: parse %q: %v", dialect, sql, err)
		return nil
	}
	defer ast.ReleaseAST(tree)
	var kinds []string
	for _, u := range tree.UncheckedStatements() {
		kinds = append(kinds, u.Kind)
	}
	return kinds
}

// testUtilityForms parses each statement and requires that those in checked
// are not reported as unchecked and those in unchecked are, once.
func testUtilityForms(t *testing.T, dialect string, checked, unchecked []string) {
	t.Helper()
	for _, sql := range checked {
		if got := uncheckedKinds(t, dialect, sql); len(got) != 0 {
			t.Errorf("%s: %q is reported as not checked: %v", dialect, sql, got)
		}
	}
	for _, sql := range unchecked {
		if got := uncheckedKinds(t, dialect, sql); len(got) != 1 {
			t.Errorf("%s: %q: unchecked = %v, want it reported once", dialect, sql, got)
		}
	}
}

// Every form compiles, and its kind is one utilityChecked can be asked for.
func TestUtilityFormsCompile(t *testing.T) {
	for _, table := range utilityForms {
		for _, f := range table {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s: %v", f.kind, r)
					}
				}()
				compileForm(f.form)
			}()
			if f.dialects == 0 || strings.TrimSpace(f.kind) != f.kind || f.kind == "" {
				t.Errorf("form %q has kind %q and dialects %b", f.form, f.kind, f.dialects)
			}
		}
	}
}

func TestUtilityFormNotation(t *testing.T) {
	cases := []struct {
		form string
		yes  []string
		no   []string
	}{
		{"A B", []string{"a B"}, []string{"a", "a b c", "'a' b", `"a" b`}},
		{"A [B]", []string{"a", "a b"}, []string{"b", "a b b"}},
		{"A [B | C D | E] F", []string{"a f", "a b f", "a c d f", "a e f"}, []string{"a c f", "a b e f"}},
		{"{A | B | C}...", []string{"a", "c b a a"}, []string{"d", "a d"}},
		{"X [A | B]...", []string{"x", "x a b"}, []string{"a", "x x"}},
		{"<id>,... X", []string{"a x", "a, x, c x", "x x"}, []string{"a, x", "a b x"}},
		{"X ( {<id> [Y]},... )", []string{"x (a, b y)"}, []string{"x ()", "x (a b)"}},
		{"X <name> [AS <id>] Y", []string{"x a.b y", "x a as y y"}, []string{"x a. y", "x a as y"}},
		{"X <num>", []string{"x 1", "x -1.5"}, []string{"x a", "x - y"}},
		{"X <val>", []string{"x 'a'", "x a.b", "x -3"}, []string{"x ="}},
		{"X <type>", []string{"x int", "x decimal(1, 2)", "x double precision", "x timestamp(3) with time zone", "x int[][3]"}, []string{"x int x", "x 1"}},
		{"X <opts>", []string{"x (a)", "x (a, b c, d = 'e', f = (1, 2), g = (h = 1))"}, []string{"x ()", "x (a b c)", "x a"}},
		{"X <eqopts>", []string{"x ()", "x (a = 1, b = [1, 2])", "x (a = 1 b = 'c')"}, []string{"x (a)", "x (a 1)"}},
		{"X <expr>", []string{"x 1 + a.b * f(2)"}, []string{"x 1 +", "x 1 a"}},
		{"X <query>", []string{"x select 1 from t"}, []string{"x selec 1", "x 1"}},
		{"X '->' <id>", []string{"x -> y"}, []string{"x y"}},
	}
	for _, tc := range cases {
		prog := compileForm(tc.form)
		match := func(sql string) bool {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.TokenizeString(sql)
			if err != nil {
				t.Fatal(err)
			}
			p := NewParser()
			p.tokens = tokens
			m := formMatcher{p: p, prog: prog, end: len(tokens) - 1, steps: formSteps(len(tokens))}
			return m.match(0, 0, 0)
		}
		for _, sql := range tc.yes {
			if !match(sql) {
				t.Errorf("%s does not match %q", tc.form, sql)
			}
		}
		for _, sql := range tc.no {
			if match(sql) {
				t.Errorf("%s matches %q", tc.form, sql)
			}
		}
	}
}

// TestUtilityForms covers, per dialect, statements in a known form (the corpus
// test in internal/benchcorpus has more) and statements that are not.
func TestUtilityForms(t *testing.T) {
	cases := []struct {
		dialect            string
		checked, unchecked []string
	}{
		{"mysql", []string{
			`LOAD DATA LOCAL INFILE '/tmp/a.csv' REPLACE INTO TABLE t CHARACTER SET utf8 FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"' ESCAPED BY '\\' LINES TERMINATED BY '\n' IGNORE 1 LINES (a, @b) SET c = @b + 1`,
			`SET GLOBAL max_connections = 10, @x := 1, SESSION sort_buffer_size = DEFAULT`,
			`SET sql_log_bin = OFF`,
			`SET @@session.sql_mode = ''`,
			`SET DEFAULT ROLE ALL TO 'a'@'%'`,
			`SET PASSWORD FOR 'a'@'%' = 'x'`,
			`SHOW TABLES IN db WHERE Tables_in_db LIKE 'a%'`,
			`SHOW INDEXES FROM t FROM db`,
			`SHOW CREATE DATABASE IF NOT EXISTS d`,
			`SHOW BINLOG EVENTS IN 'log.1' FROM 4 LIMIT 0, 10`,
			`SHOW REPLICA STATUS FOR CHANNEL 'c'`,
			`SHOW WARNINGS LIMIT 5`,
			`SHOW COUNT(*) ERRORS`,
			`SHOW PROFILE CPU, BLOCK IO FOR QUERY 2`,
			`LOCK TABLES a AS x READ LOCAL, b LOW_PRIORITY WRITE`,
			`ANALYZE TABLE t UPDATE HISTOGRAM ON a, b WITH 16 BUCKETS`,
			`CHECK TABLE t, u FOR UPGRADE`,
			`CHECKSUM TABLE t QUICK`,
			`KILL CONNECTION 5`,
			`FLUSH TABLES t, u WITH READ LOCK`,
			`FLUSH BINARY LOGS, STATUS`,
			`RENAME USER 'a'@'%' TO 'b'@'%'`,
			`PURGE BINARY LOGS BEFORE '2024-01-01 00:00:00'`,
			`RESET MASTER`,
			`XA COMMIT 'a', 'b', 1 ONE PHASE`,
			`HANDLER t OPEN AS h`,
			`DO SLEEP(1), 2`,
			`CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'a', SOURCE_PORT = 3306 FOR CHANNEL 'c'`,
			`HANDLER t READ idx = (1, 2) WHERE a > 1 LIMIT 3`,
			`INSTALL PLUGIN p SONAME 'p.so'`,
			`CREATE USER 'a'@'%' IDENTIFIED WITH caching_sha2_password BY 'x' REQUIRE SSL WITH MAX_QUERIES_PER_HOUR 10 PASSWORD EXPIRE INTERVAL 90 DAY`,
			`ALTER USER 'a'@'%' ACCOUNT UNLOCK`,
			`CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'r', HOST '1.1.1.1', DATABASE 'd')`,
			`DROP SERVER IF EXISTS s`,
			`ALTER TABLE t ADD UNIQUE KEY u (a(10), b DESC) USING BTREE COMMENT 'x'`,
			`ALTER TABLE t ADD PARTITION (PARTITION p3 VALUES LESS THAN (2000), PARTITION p4 VALUES LESS THAN MAXVALUE)`,
			`ALTER TABLE t REORGANIZE PARTITION p0 INTO (PARTITION n0 VALUES IN (1, 2))`,
			`ALTER TABLE t EXCHANGE PARTITION p WITH TABLE u WITHOUT VALIDATION`,
			`ALTER TABLE t ORDER BY a, b DESC`,
			`ALTER TABLE t ENGINE = InnoDB ROW_FORMAT = DYNAMIC`,
		}, []string{
			`LOAD DATA nonsense`,
			`LOAD DATA INFILE 'f' INTO TABLE t nonsense`,
			`SET NAMES utf8 nonsense x`,
			`SET a b`,
			`SHOW nonsense foo bar`,
			`SHOW TABLES nonsense FROM x`,
			`USE foo bar baz`,
			`OPTIMIZE nonsense x y`,
			`LOCK TABLES t nonsense`,
			`CREATE USER nonsense foo bar`,
			`CREATE DATABASE d nonsense x`,
			`XA nonsense 'a'`,
			`KILL nonsense x`,
			`ALTER TABLE t ENGINE = InnoDB nonsense x`,
			`ALTER TABLE t ADD INDEX foo bar baz`,
			`FLUSH nonsense x`,
		}},
		{"mariadb", []string{
			`SET STATEMENT max_statement_time = 1, sort_buffer_size = 100 FOR SELECT 1`,
			`SHOW ALL SLAVES STATUS`,
			`ANALYZE TABLE t PERSISTENT FOR COLUMNS (a) INDEXES ALL`,
			`EXECUTE IMMEDIATE 'SELECT ?' USING 1`,
			`KILL HARD QUERY ID 5`,
			`BACKUP STAGE BLOCK_COMMIT`,
			`ALTER TABLE t ADD PERIOD FOR p (a, b)`,
		}, []string{
			`SET STATEMENT nonsense`,
			`BACKUP nonsense x`,
			`SHOW nonsense x y`,
		}},
		{"clickhouse", []string{
			`SET a = 1, b = 'x'`,
			`SHOW TABLES FROM d ILIKE 'a%' LIMIT 5`,
			`SHOW CREATE DICTIONARY d FORMAT Vertical`,
			`SHOW PROCESSLIST`,
			`SYSTEM START MERGES ON CLUSTER c d.t`,
			`SYSTEM DROP MARK CACHE`,
			`SYSTEM SYNC REPLICA d.t STRICT`,
			`OPTIMIZE TABLE t ON CLUSTER c PARTITION ID 'x' FINAL DEDUPLICATE BY a, b`,
			`KILL MUTATION WHERE is_done = 0`,
			`DETACH TABLE t PERMANENTLY`,
			`ATTACH TABLE IF NOT EXISTS t`,
			`CHECK TABLE t PARTITION '2024'`,
			`BACKUP TABLE d.t TO Disk('b', 'x.zip')`,
			`ALTER TABLE t MOVE PARTITION '2024' TO DISK 'slow'`,
			`ALTER TABLE t MODIFY TTL d + INTERVAL 1 DAY TO VOLUME 'v'`,
			`ALTER TABLE t MODIFY ORDER BY (a, b)`,
			`CREATE USER u IDENTIFIED WITH plaintext_password BY 'x' HOST IP '10.0.0.0/8' DEFAULT ROLE r SETTINGS max_threads = 4 READONLY`,
			`CREATE QUOTA q FOR INTERVAL 1 HOUR MAX queries = 100, errors = 10 TO ALL EXCEPT u`,
			`DROP ROW POLICY p ON t`,
			`DROP USER IF EXISTS u, v`,
		}, []string{
			`OPTIMIZE nonsense x y`,
			`SYSTEM nonsense x`,
			`EXCHANGE TABLES a, b`,
			`CREATE QUOTA q nonsense x`,
			`ALTER TABLE t MOVE nonsense foo`,
			`ALTER TABLE t FREEZE blah foo`,
		}},
		{"postgresql", []string{
			`SET datestyle = ISO, DMY`,
			`SET ROLE none`,
			`SET SESSION AUTHORIZATION bob`,
			`SET CONSTRAINTS ALL DEFERRED`,
			`SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY`,
			`SET TIME ZONE INTERVAL '-08:00' HOUR TO MINUTE`,
			`SHOW TIME ZONE`,
			`CREATE EVENT TRIGGER e ON ddl_command_start EXECUTE FUNCTION f()`,
			`ALTER TABLE t ALTER COLUMN a ADD GENERATED ALWAYS AS IDENTITY (START WITH 5)`,
			`ALTER TABLE s.t ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY (
				SEQUENCE NAME s.t_id_seq START WITH 1 INCREMENT BY 1 NO MINVALUE NO MAXVALUE CACHE 1)`,
			`ALTER TABLE t ALTER a SET STORAGE EXTERNAL`,
			`RESET work_mem`,
			`DISCARD ALL`,
			`CLUSTER t USING i`,
			`REINDEX (VERBOSE) TABLE CONCURRENTLY t`,
			`FETCH FORWARD 10 FROM c`,
			`CLOSE ALL`,
			`CHECKPOINT`,
			`LOAD 'auto_explain'`,
			`REASSIGN OWNED BY a TO b`,
			`IMPORT FOREIGN SCHEMA s LIMIT TO (a, b) FROM SERVER x INTO y`,
			`COMMENT ON FUNCTION f(int, text) IS NULL`,
			`COMMENT ON CONSTRAINT c ON t IS 'x'`,
			`DROP FUNCTION IF EXISTS f(a int, OUT b text) CASCADE`,
			`DROP TRIGGER g ON t`,
			`DROP EXTENSION hstore, cube CASCADE`,
			`DROP DATABASE d WITH (FORCE)`,
			`CREATE TYPE p AS (a int, b text)`,
			`ALTER TYPE mood ADD VALUE IF NOT EXISTS 'x' BEFORE 'y'`,
			`ALTER DOMAIN d DROP NOT NULL`,
			`ALTER SEQUENCE s RESTART WITH 5`,
			`ALTER ROLE r IN DATABASE d SET search_path = a, b`,
			`ALTER USER u WITH PASSWORD 'x' VALID UNTIL '2030-01-01'`,
			`CREATE DATABASE d WITH OWNER = o ENCODING 'UTF8' TEMPLATE template0`,
			`CREATE POLICY p ON t AS RESTRICTIVE FOR UPDATE TO a, b USING (x = 1) WITH CHECK (y = 2)`,
			`CREATE PUBLICATION p FOR TABLE a, b`,
			`CREATE SUBSCRIPTION s CONNECTION 'host=a' PUBLICATION p WITH (copy_data = false)`,
			`CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'a', port '1')`,
			`CREATE USER MAPPING FOR CURRENT_USER SERVER s OPTIONS (user 'a', password 'b')`,
			`ALTER INDEX i SET (fillfactor = 70)`,
			`ALTER VIEW v RENAME TO w`,
			`ALTER SYSTEM SET wal_level = replica`,
			`ALTER TABLE t ENABLE TRIGGER ALL`,
			`ALTER TABLE t REPLICA IDENTITY USING INDEX i`,
			`ALTER TABLE t ATTACH PARTITION p FOR VALUES WITH (MODULUS 4, REMAINDER 0)`,
			`ALTER TABLE t SET LOGGED`,
		}, []string{
			`SET foo bar baz`,
			`DROP SCHEMA nonsense foo bar`,
			`COMMENT ON nonsense x IS 'a'`,
			`COMMENT ON TABLE t IS 5`,
			`ALTER SEQUENCE foo nonsense`,
			`CREATE POLICY nonsense foo`,
			`CREATE TYPE t AS nonsense ('a')`,
			`CREATE EXTENSION e nonsense x`,
			`LOCK nonsense IN x MODE`,
			`ALTER TABLE t SET foo bar`,
			`ALTER TABLE t OWNER TO a b`,
			`ALTER TABLE t ADD CONSTRAINT c CHECK (a > 1) NOT nonsense`,
		}},
		{"redshift", []string{
			`UNLOAD ('SELECT * FROM t') TO 's3://b/p_' IAM_ROLE 'arn:aws:iam::1:role/r' FORMAT AS PARQUET PARTITION BY (a, b) INCLUDE MAXFILESIZE 100 MB ALLOWOVERWRITE`,
			`UNLOAD ('SELECT 1') TO 's3://b/p_' CREDENTIALS 'aws_iam_role=x' DELIMITER AS '|' GZIP PARALLEL OFF HEADER`,
			`SET query_group TO 'x'`,
			`CREATE EXTERNAL TABLE s.t (a int) STORED AS PARQUET LOCATION 's3://x'`,
			`COMMENT ON TABLE t IS 'x'`,
			`ALTER TABLE t APPEND FROM u IGNOREEXTRA`,
			`CREATE USER u PASSWORD 'x' CREATEDB CONNECTION LIMIT 5`,
		}, []string{
			`UNLOAD nonsense`,
			`UNLOAD ('SELECT 1') TO 's3://b' nonsense`,
			`SET a b c`,
		}},
		{"sqlite", []string{
			`ATTACH 'a.db' AS a`,
			`DETACH a`,
			`CREATE VIRTUAL TABLE t USING rtree(id, minX, maxX)`,
			`DROP TRIGGER t`,
		}, []string{
			`ATTACH 'a.db' nonsense a`,
			`CREATE VIRTUAL TABLE t nonsense x`,
		}},
		{"oracle", []string{
			`SET ROLE a IDENTIFIED BY x, b`,
			`ANALYZE INDEX i VALIDATE STRUCTURE`,
			`FLASHBACK TABLE t TO SCN 123 ENABLE TRIGGERS`,
			`PURGE RECYCLEBIN`,
			`DROP PUBLIC SYNONYM s`,
			`DROP TYPE t FORCE`,
			`CREATE DIRECTORY d AS '/tmp'`,
			`CREATE TYPE t AS OBJECT (a NUMBER, b VARCHAR2(10)) NOT FINAL`,
			`CREATE TYPE t AS TABLE OF VARCHAR2(10)`,
			`ALTER INDEX i REBUILD ONLINE TABLESPACE x PARALLEL 4`,
			`ALTER PACKAGE p COMPILE BODY`,
			`ALTER DATABASE DATAFILE '/a.dbf' RESIZE 100M`,
			`ALTER DATABASE OPEN READ ONLY`,
			`ALTER TABLE t MODIFY CONSTRAINT c DISABLE`,
			`ALTER TABLE t MOVE PARTITION p TABLESPACE x COMPRESS`,
			`ALTER TABLE t SPLIT PARTITION p AT (10) INTO (PARTITION a, PARTITION b)`,
			`ALTER TABLE t SHRINK SPACE CASCADE`,
			`ALTER TABLE t ADD CONSTRAINT c CHECK (a > 1) DISABLE`,
		}, []string{
			`ALTER SESSION nonsense x`,
			`CREATE SEQUENCE s nonsense x`,
			`FLASHBACK TABLE t nonsense x`,
			`CREATE PROFILE p nonsense x`,
			`ALTER TABLE t MOVE nonsense x`,
			`DROP USER a nonsense b`,
		}},
		{"sqlserver", []string{
			`BULK INSERT dbo.t FROM 'c:\x.csv' WITH (FORMAT = 'CSV', FIRSTROW = 2, TABLOCK, ORDER (a ASC))`,
			`SET QUOTED_IDENTIFIER, ANSI_NULLS ON`,
			`SET STATISTICS IO, TIME ON`,
			`SET DATEFORMAT dmy`,
			`SET LOCK_TIMEOUT -1`,
			`DBCC FREEPROCCACHE`,
			`CREATE EXTERNAL DATA SOURCE s WITH (LOCATION = 'x')`,
			`DBCC CHECKIDENT ('dbo.t', RESEED, 0)`,
			`DBCC SHRINKFILE (1, 100) WITH NO_INFOMSGS`,
			`UPDATE STATISTICS dbo.t i WITH FULLSCAN, NORECOMPUTE`,
			`GRANT EXECUTE ON SCHEMA::dbo TO r WITH GRANT OPTION`,
			`GRANT VIEW DEFINITION TO u`,
			`DENY SELECT (a, b) ON dbo.t TO u CASCADE`,
			`REVOKE GRANT OPTION FOR SELECT ON t FROM u CASCADE`,
			`RECONFIGURE WITH OVERRIDE`,
			`BACKUP DATABASE d TO DISK = 'c:\d.bak' WITH COMPRESSION, STATS = 10`,
			`RESTORE DATABASE d FROM DISK = 'c:\d.bak' WITH MOVE 'a' TO 'c:\a.mdf', REPLACE`,
			`CREATE LOGIN l WITH PASSWORD = 'x', CHECK_POLICY = OFF`,
			`CREATE USER u FOR LOGIN l WITH DEFAULT_SCHEMA = dbo`,
			`ALTER ROLE db_owner ADD MEMBER u`,
			`ALTER DATABASE d SET SINGLE_USER WITH ROLLBACK IMMEDIATE`,
			`ALTER DATABASE d ADD FILE (NAME = a, FILENAME = 'c:\a.ndf', SIZE = 5) TO FILEGROUP g`,
			`CREATE PARTITION FUNCTION f (int) AS RANGE RIGHT FOR VALUES (1, 2)`,
			`CREATE PARTITION SCHEME s AS PARTITION f ALL TO (a)`,
			`ALTER INDEX i ON t REBUILD PARTITION = 3 WITH (DATA_COMPRESSION = PAGE)`,
			`ALTER SCHEMA a TRANSFER dbo.t`,
			`ALTER TABLE t SWITCH PARTITION 1 TO u PARTITION 1`,
			`ALTER TABLE t SET (SYSTEM_VERSIONING = OFF)`,
			`ALTER TABLE t DISABLE TRIGGER ALL`,
			`DROP USER IF EXISTS u`,
			`DISABLE TRIGGER g ON t`,
		}, []string{
			`BULK INSERT nonsense nonsense`,
			`BULK INSERT t FROM 'f' WITH (nonsense = 1)`,
			`SET nonsense ON`,
			`DBCC nonsense (1)`,
			`GRANT nonsense ON t TO u`,
			`ALTER DATABASE d nonsense x`,
			`ALTER INDEX i ON t nonsense x`,
		}},
		{"snowflake", []string{
			`COPY INTO t (a, b) FROM @s/p FILES = ('a.csv') FILE_FORMAT = (TYPE = CSV SKIP_HEADER = 1) ON_ERROR = 'CONTINUE'`,
			`COPY INTO @s/out FROM (SELECT * FROM t) FILE_FORMAT = (FORMAT_NAME = 'f') HEADER = TRUE`,
			`SET (a, b) = (1, 2)`,
			`UNSET a`,
			`SHOW TERSE TABLES LIKE 'a%' IN SCHEMA d.s STARTS WITH 'a' LIMIT 5`,
			`SHOW GRANTS OF ROLE r`,
			`EXECUTE TASK t`,
			`CREATE SCHEMA s CLONE p AT (OFFSET => -60) DATA_RETENTION_TIME_IN_DAYS = 1`,
			`CREATE STREAM s ON TABLE t AT (TIMESTAMP => '2024-01-01'::timestamp)`,
			`CREATE STORAGE INTEGRATION i TYPE = EXTERNAL_STAGE STORAGE_PROVIDER = 'S3' ENABLED = TRUE STORAGE_ALLOWED_LOCATIONS = ('s3://a/', 's3://b/')`,
			`CREATE ROW ACCESS POLICY p AS (a VARCHAR) RETURNS BOOLEAN -> a = 'x'`,
			`ALTER SESSION UNSET TIMEZONE, QUERY_TAG`,
			`ALTER SCHEMA a SWAP WITH b`,
			`ALTER TASK t MODIFY AS SELECT 1`,
			`ALTER TABLE t DROP ALL ROW ACCESS POLICIES`,
			`ALTER TABLE t ADD SEARCH OPTIMIZATION ON EQUALITY(a)`,
			`DROP FUNCTION f(INT, VARCHAR)`,
			`DROP WAREHOUSE IF EXISTS w`,
			`UNDROP SCHEMA s`,
			`GET @~/a file:///tmp/`,
		}, []string{
			`COPY INTO nonsense`,
			`COPY INTO t FROM @s nonsense x`,
			`ALTER WAREHOUSE w nonsense x`,
			`CREATE WAREHOUSE w nonsense x`,
			`SHOW nonsense x`,
			`USE ROLE a b`,
			`ALTER TABLE t SET foo bar`,
			`CREATE STAGE s nonsense x`,
		}},
		{"bigquery", []string{
			`LOAD DATA INTO d.t (a INT64, b STRING) PARTITION BY a CLUSTER BY b FROM FILES (format = 'CSV', uris = ['gs://b/*.csv'])`,
			`LOAD DATA OVERWRITE d.t FROM FILES (format = 'PARQUET', uris = ['gs://b/a']) WITH PARTITION COLUMNS (dt DATE)`,
			`EXPORT DATA OPTIONS (uri = 'gs://b/*.csv', format = 'CSV', overwrite = true) AS SELECT 1`,
			`SET x = 5`,
			`ALTER TABLE d.t SET OPTIONS (description = 'x')`,
			`RAISE USING MESSAGE = 'x'`,
			`SET (a, b) = (1, 2)`,
			`ASSERT x > 1 AS 'bad'`,
			`EXECUTE IMMEDIATE 'SELECT ?' INTO a USING 1 AS b`,
			`CREATE SCHEMA IF NOT EXISTS p.d OPTIONS (location = 'us', labels = [('a', 'b')])`,
			`ALTER SCHEMA d SET OPTIONS (default_table_expiration_days = 3.5)`,
			`DROP SCHEMA IF EXISTS d CASCADE`,
			`CREATE EXTERNAL TABLE d.t OPTIONS (format = 'CSV', uris = ['gs://b/a'])`,
			`CREATE SNAPSHOT TABLE d.s CLONE d.t FOR SYSTEM_TIME AS OF CURRENT_TIMESTAMP()`,
			`CREATE ROW ACCESS POLICY p ON d.t GRANT TO ('user:a@b.c') FILTER USING (r = 'x')`,
		}, []string{
			`LOAD DATA nonsense`,
			`LOAD DATA INTO t FROM nonsense`,
			`EXPORT DATA nonsense`,
			`EXPORT DATA OPTIONS (uri 'x') AS SELECT 1`,
			`ALTER SCHEMA d SET nonsense x`,
		}},
		{"duckdb", []string{
			`SET SESSION threads TO 4`,
			`SET VARIABLE v = (SELECT max(a) FROM t)`,
			`RESET VARIABLE v`,
			`SHOW TABLES FROM s`,
			`SHOW ALL TABLES`,
			`DESCRIBE FROM t SELECT a`,
			`SUMMARIZE 'data/*.parquet'`,
			`SELECT column_name FROM (DESCRIBE t)`,
			`PRAGMA table_info('t')`,
			`CALL dbgen(sf = 1)`,
			`COPY t (a, b) FROM 'a.csv' (HEADER, DELIMITER '|', columns {'a': 'INT'})`,
			`COPY (FROM t WHERE a) TO 'out' (FORMAT parquet, PARTITION_BY (d), OVERWRITE_OR_IGNORE)`,
			`COPY FROM DATABASE a TO b (SCHEMA)`,
			`EXPORT DATABASE a TO 'dir' (FORMAT parquet)`,
			`ATTACH OR REPLACE DATABASE 'a.db' AS a (READ_ONLY true)`,
			`INSTALL spatial FROM community VERSION '1.0'`,
			`FORCE CHECKPOINT d`,
			`EXECUTE p(a := 1, b => 2)`,
			`COMMENT ON MACRO TABLE m IS 'x'`,
			`CREATE TEMP SEQUENCE s START 1 INCREMENT BY 2 NO MAXVALUE CYCLE`,
			`CREATE TYPE e AS ENUM (SELECT a FROM t)`,
			`CREATE TYPE s AS STRUCT(a INTEGER, b VARCHAR[])`,
			`CREATE MACRO m(a, b := 1) AS a + b, (a) AS a`,
			`CREATE OR REPLACE MACRO m(a) AS TABLE SELECT * FROM t WHERE id = a`,
			`CREATE PERSISTENT SECRET s IN local_file (TYPE s3, KEY_ID 'k')`,
			`DROP PERSISTENT SECRET IF EXISTS s FROM local_file`,
			`ALTER TABLE t SET SORTED BY (a DESC NULLS LAST)`,
			`ALTER TABLE t ADD COLUMN s.a INTEGER`,
		}, []string{
			`COPY nonsense`,
			`COPY t TO 'a' nonsense x`,
			`ATTACH 'a.db' nonsense x`,
			`SET a b`,
			`SHOW nonsense x y`,
			`SUMMARIZE t x`,
			`SELECT * FROM (DESCRIBE t x)`,
			`INSTALL a b`,
			`PRAGMA a b`,
			`CREATE MACRO m(a) nonsense x`,
			`CREATE TYPE e nonsense x`,
			`CREATE SEQUENCE s nonsense x`,
			`ALTER TABLE t SET SORTED BY nonsense x`,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.dialect, func(t *testing.T) { testUtilityForms(t, tc.dialect, tc.checked, tc.unchecked) })
		t.Run(tc.dialect+"/none", func(t *testing.T) {
			// Without a dialect the forms of every dialect count. Some of these
			// statements do not parse then, so only those that do are tested.
			for _, sql := range tc.checked {
				if tree, err := parseNoDialect(sql); err == nil {
					if got := tree.UncheckedStatements(); len(got) != 0 {
						t.Errorf("%q is reported as not checked: %v", sql, got)
					}
				}
			}
		})
	}
}

func parseNoDialect(sql string) (*ast.AST, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return nil, err
	}
	return NewParser().ParseFromModelTokens(tokens)
}

// A long list, and a form whose alternatives overlap, are matched in time
// linear in the length of the statement.
func TestUtilityFormsStayLinear(t *testing.T) {
	stepsFor := func(n int) int {
		p := NewParser(WithDialect("mysql"))
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		tokens, err := tkz.TokenizeString("DROP USER " + strings.Repeat("a, ", n) + "b nonsense c")
		if err != nil {
			t.Fatal(err)
		}
		p.tokens = tokens
		m := formMatcher{p: p, prog: compileForm("DROP {USER | ROLE} [IF EXISTS] <account>,..."), end: len(tokens) - 1, steps: 1 << 30}
		if m.match(0, 0, 0) {
			t.Fatal("matched")
		}
		return 1<<30 - m.steps
	}
	if small, large := stepsFor(100), stepsFor(1000); large > 11*small {
		t.Errorf("%d steps for 100 names, %d for 1000", small, large)
	}
	long := "RENAME TABLE " + strings.Repeat("a TO b, ", 1500) + "c TO d"
	if got := uncheckedKinds(t, "mysql", long); len(got) != 0 {
		t.Errorf("long RENAME TABLE is reported as not checked: %v", got)
	}
}

// A form that can read the same text in two ways backtracks into it. The
// tokens read again count as steps, or a few ambiguous columns before one long
// expression would keep the parser busy for minutes.
func TestUtilityFormStepsCountTokens(t *testing.T) {
	p := NewParser(WithDialect("snowflake"))
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	for _, tc := range []struct{ form, item, long, end string }{
		{"C {A {( <expr> ) | <expr>}},...", "A (1), ", "A (" + strings.Repeat("1+", 1000) + "1)", " x"},
		{"C {A {( <expr> ) | <expr>}},...", "A (1), ", "A (" + strings.Repeat("1+", 1000), "+"},
		{"C {A {<opts> | <opts>}},...", "A (a = 1), ", "A (" + strings.Repeat("a = 1, ", 500), "!"},
		{"C {A {<cols> | <cols>}},...", "A (a), ", "A (" + strings.Repeat("a, ", 1000), "!"},
		{"C {A {<type> | <type>}},...", "A a(1), ", "A a(" + strings.Repeat("1, ", 1000) + "1)", "[x"},
		{"C {A {<name> | <name>}},...", "A a, ", "A " + strings.Repeat("a.", 1000), "!"},
	} {
		tokens, err := tkz.TokenizeString("C " + strings.Repeat(tc.item, 20) + tc.long + tc.end)
		if err != nil {
			t.Fatal(err)
		}
		p.tokens = tokens
		m := formMatcher{p: p, prog: compileForm(tc.form), end: len(tokens) - 1}
		m.steps = formSteps(m.end)
		if m.match(0, 0, 0) {
			t.Fatalf("%s: matched", tc.form)
		}
		if m.steps >= 0 {
			t.Errorf("%s: %d steps left after 2^20 paths", tc.form, m.steps)
		}
	}
}
