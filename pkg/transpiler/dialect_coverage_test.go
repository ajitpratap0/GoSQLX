// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSQLServerOmittedSchemaRefused(t *testing.T) {
	// PostgreSQL accepts three-part names, so the missing schema matters.
	for _, sql := range []string{
		"SELECT id FROM db..t",
		"TRUNCATE TABLE db..t",
		"DROP TABLE db..t",
		"CREATE TABLE db..t (id INT)",
		"CREATE INDEX ix ON db..t (id)",
	} {
		for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dBigQuery, dRedshift} {
			wantRefusal(t, sql, dSQLServer, to, "..t")
		}
	}
}

func TestParenthesizedJoinAliasTargets(t *testing.T) {
	const join = "SELECT j.id FROM (a JOIN b USING (id)) AS j WHERE j.id = 1"
	const translated = "SELECT j.id FROM (a INNER JOIN b USING (id)) j WHERE j.id = 1"
	wantTranspiled(t, join, dPostgres, dSQLite, translated)
	wantTranspiled(t, join, dSQLite, dPostgres, translated)
	for _, from := range []keywords.SQLDialect{dPostgres, dSQLite} {
		wantRefusal(t, join, from, dMySQL, "alias after a parenthesized join")
	}
}

func TestDialectCoveragePreserved(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{dMySQL, dMariaDB, "SELECT CHAR(n USING utf8mb4) FROM t"},
		{dMySQL, dMariaDB, "SELECT CHAR(n USING cs) FROM t"},
		{dBigQuery, dClickHouse, "SELECT offset, values FROM t"},
		{dSQLServer, dPostgres, "SELECT start AS start, window AS window FROM t"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=MergeTree() ORDER BY a"},
		{dClickHouse, dGeneric, "CREATE TABLE t (k UInt64, v String) ENGINE=Join(ANY, LEFT, k)"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=Distributed('cluster', currentDatabase(), t, rand())"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=S3(c, filename = currentDatabase() || 'x')"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=ReplicatedMergeTree('/a/' || currentDatabase(), 'r') ORDER BY a"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.sql)
	}
}

func TestMultiColumnCountDistinctRefused(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dSQLite, dOracle} {
			wantRefusal(t, "SELECT COUNT(DISTINCT a, b) FROM t", from, to, "COUNT(DISTINCT multiple expressions)")
		}
	}
}

func TestDialectCoverageRefusals(t *testing.T) {
	for _, tc := range []struct {
		from           keywords.SQLDialect
		sql, construct string
	}{
		{dBigQuery, "SELECT values FROM t", "bare column name VALUES"},
		{dClickHouse, "SELECT interval FROM t", "bare column name INTERVAL"},
		{dClickHouse, "SELECT * APPLY quantile(0.9) FROM t", "APPLY"},
		{dClickHouse, "ALTER TABLE mv MODIFY QUERY SELECT a, b FROM t SETTINGS max_threads = 2, max_block_size = 100", "ClickHouse ALTER TABLE MODIFY"},
	} {
		wantRefusal(t, tc.sql, tc.from, dPostgres, tc.construct)
	}
}

func TestDialectCoverageTranslated(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dMySQL, dSQLServer, "TABLE t ORDER BY id LIMIT 2,0", "SELECT TOP 0 * FROM t ORDER BY id"},
		{dMySQL, dPostgres, "TABLE a UNION ALL TABLE b", "TABLE a UNION ALL TABLE b"},
		{dPostgres, dMySQL, "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (x INT PATH '$')) jt", "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (x INT PATH '$')) jt"},
		{dClickHouse, dBigQuery, "SELECT * EXCEPT (x) EXCEPT (y) FROM t", "SELECT * EXCEPT (x, y) FROM t"},
		{dPostgres, dRedshift, "SELECT 'abc' !~~ 'a%'", "SELECT 'abc' NOT LIKE 'a%'"},
		{dMySQL, dSQLServer, "SELECT * FROM t ORDER BY id LIMIT 2,0", "SELECT * FROM t ORDER BY id OFFSET 2 ROWS FETCH NEXT 0 ROWS ONLY"},
		{dMySQL, dSQLServer, "SELECT * FROM t LIMIT 0", "SELECT TOP 0 * FROM t"},
		{dMySQL, dSQLServer, "TABLE t LIMIT 0", "SELECT TOP 0 * FROM t"},
		{dPostgres, dSQLite, "SELECT j.id FROM (a JOIN b USING (id)) j", "SELECT j.id FROM (a INNER JOIN b USING (id)) j"},
		{dPostgres, dSQLite, "SELECT x.id FROM x JOIN (a JOIN b USING (id)) j ON j.id = x.id", "SELECT x.id FROM x INNER JOIN (a INNER JOIN b USING (id)) j ON j.id = x.id"},
		{dSQLServer, dMySQL, "SELECT * FROM {oj a LEFT OUTER JOIN b ON a.id = b.id}", "SELECT * FROM { OJ a LEFT OUTER JOIN b ON a.id = b.id }"},
		{dPostgres, dClickHouse, "SELECT a[1].b FROM t", "SELECT a[1].b FROM t"},
		{dSnowflake, dBigQuery, "SELECT a[1].b FROM t", "SELECT a[1].b FROM t"},
		{dOracle, dSnowflake, "SELECT NTH_VALUE(x, 1) FROM LAST OVER (PARTITION BY y) FROM t", "SELECT NTH_VALUE(x, 1) FROM LAST OVER (PARTITION BY y) FROM t"},
		{dOracle, dSnowflake, "SELECT NTH_VALUE(x, 1) FROM LAST OVER (ORDER BY x ROWS UNBOUNDED PRECEDING) FROM t", "SELECT NTH_VALUE(x, 1) FROM LAST OVER (ORDER BY x ROWS UNBOUNDED PRECEDING) FROM t"},
		{dClickHouse, dBigQuery, "SELECT * EXCEPT (x) EXCEPT (y) EXCEPT (x, z) FROM t", "SELECT * EXCEPT (x, y, z) FROM t"},
		{dClickHouse, dBigQuery, "SELECT * EXCEPT (x) REPLACE (y + 1 AS y) FROM t", "SELECT * EXCEPT (x) REPLACE (y + 1 AS y) FROM t"},
		{dPostgres, dMySQL, "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (n FOR ORDINALITY, x INT PATH '$' DEFAULT '0' ON EMPTY)) jt", "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (n FOR ORDINALITY, x INT PATH '$' DEFAULT '0' ON EMPTY)) jt"},
		{dPostgres, dRedshift, "SELECT 'abc' ~~* 'a%'", "SELECT 'abc' ILIKE 'a%'"},
		{dPostgres, dRedshift, "SELECT a !~~* lower(b) OR x FROM t", "SELECT a NOT ILIKE lower(b) OR x FROM t"},
		{dPostgres, dMySQL, "SELECT a = ANY (SELECT b FROM u) FROM t", "SELECT a = ANY (SELECT b FROM u) FROM t"},
		{dSQLite, dPostgres, "SELECT j.id FROM (a JOIN b ON a.id=b.id) AS j WHERE j.id > 1", "SELECT j.id FROM (a INNER JOIN b ON a.id = b.id) j WHERE j.id > 1"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

// TestDialectCoverageMeaningRefused lists statements that the target would
// read with another meaning, so translation names the construct instead.
func TestDialectCoverageMeaningRefused(t *testing.T) {
	for _, tc := range []struct {
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{dPostgres, dMySQL, "DELETE FROM t WHERE TRUE # ANY (SELECT FALSE)", "# ANY operator"},
		{dSQLServer, dSnowflake, "DELETE FROM db..t WHERE id = 1", "SQL Server database..table"},
		{dOracle, dSnowflake, "SELECT NTH_VALUE(x, 1) FROM LAST OVER (ORDER BY x) FROM t", "NTH_VALUE FROM LAST without a window frame"},
		{dPostgres, dBigQuery, "SELECT a[1].b FROM t", "field after array subscript"},
		{dSnowflake, dSQLite, "SELECT LIKE('abc', 'a%')", "LIKE() function"},
		{dOracle, dBigQuery, "MERGE INTO t USING u ON (t.id=u.id) WHEN MATCHED THEN UPDATE SET a=u.a DELETE WHERE t.a=0", "Oracle MERGE action with WHERE"},
		{dPostgres, dSQLite, "SELECT j.* FROM (a JOIN b USING (id)) j", "alias.* of a parenthesized join group"},
		{dSQLite, dPostgres, "SELECT a.id FROM (a JOIN b ON a.id=b.id) AS j", "table name inside a join group with an alias"},
		{dSQLServer, dMySQL, "SELECT * FROM {oj a FULL OUTER JOIN b ON a.id = b.id}", "{ OJ ... FULL OUTER JOIN }"},
		{dSQLServer, dSnowflake, "TRUNCATE TABLE db..t", "SQL Server database..table"},
		{dSQLServer, dSnowflake, "DROP TABLE db..t", "SQL Server database..table"},
		{dSQLServer, dSnowflake, "CREATE TABLE db..t (a INT)", "SQL Server database..table"},
		{dSQLServer, dSnowflake, "CREATE INDEX i ON db..t (a)", "SQL Server database..table"},
		{dSQLServer, dMySQL, "UPDATE db..t SET a = 1", "3-part name db..t"},
		{dSQLServer, dSnowflake, "MERGE INTO db..t USING u ON (t.id = u.id) WHEN MATCHED THEN DELETE;", "SQL Server database..table"},
		{dPostgres, dSQLite, "SELECT x.id, j.* FROM x JOIN (a JOIN b USING (id)) j ON j.id = x.id", "alias.* of a parenthesized join group"},
		{dSQLServer, dPostgres, "SELECT * FROM {oj a FULL OUTER JOIN b ON a.id = b.id}", "{ OJ ... } outer join"},
		{dPostgres, dSnowflake, "SELECT a[1].b FROM t", "field after array subscript"},
		{dSQLite, dSnowflake, "SELECT LIKE('a%', 'abc')", "LIKE() function"},
		{dClickHouse, dBigQuery, "SELECT * REPLACE (y + 1 AS y) EXCEPT (x) FROM t", "ClickHouse ordered * modifiers (EXCEPT, REPLACE, APPLY)"},
		{dPostgres, dMySQL, "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (x INT)) jt", "JSON_TABLE ... COLUMNS syntax"},
		{dPostgres, dMySQL, "SELECT 'abc' ~~ 'a%'", "PostgreSQL ~~ operator"},
		{dOracle, dSnowflake, "MERGE INTO t USING u ON (t.id=u.id) WHEN MATCHED THEN UPDATE SET a=u.a DELETE WHERE t.a=0", "Oracle MERGE action with WHERE"},
		{dOracle, dRedshift, "MERGE INTO t USING u ON (t.id=u.id) WHEN MATCHED THEN UPDATE SET a=u.a WHERE t.a=0", "Oracle MERGE action with WHERE"},
		{dPostgres, dRedshift, "SELECT a + b ~~ c FROM t", "PostgreSQL ~~ operator"},
		{dPostgres, dSnowflake, "SELECT a && ANY (ARRAY[1]) FROM t", "&& ANY operator"},
		{dSQLite, dPostgres, "SELECT j.id FROM (a JOIN b ON a.id=b.id) AS j WHERE b.id > 1", "table name inside a join group with an alias"},
		{dSQLite, dPostgres, "SELECT j.id FROM x JOIN (a AS q JOIN b ON q.id=b.id) AS j ON q.id = x.id", "table name inside a join group with an alias"},
		{dSQLite, dPostgres, "SELECT j.id FROM (a JOIN b ON a.id=b.id) AS j ORDER BY (SELECT a.id)", "table name inside a join group with an alias"},
	} {
		if out, err := Transpile(tc.sql, tc.from, tc.to); err == nil || !strings.Contains(err.Error(), tc.construct) {
			t.Errorf("%s -> %s %q: got %q, %v; want a refusal naming %q", tc.from, tc.to, tc.sql, out, err, tc.construct)
		}
	}
}
