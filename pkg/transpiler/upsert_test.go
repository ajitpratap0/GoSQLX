// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The outputs marked "ran" were compared with the source statement by the
// table contents they leave, on PostgreSQL 17 (which also ran the MERGE
// statements, without HOLDLOCK and FROM DUAL), MySQL 8.4, MariaDB 11.8 and
// SQLite. SQL Server, Oracle, Snowflake and BigQuery themselves were not run.
func TestTranslateUpsert(t *testing.T) {
	const table = "CREATE TABLE w (k INT PRIMARY KEY, n INT);\n"
	for _, c := range []struct {
		name, sql string
		from, to  keywords.SQLDialect
		want      string
	}{
		{"update", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = w.n + EXCLUDED.n", dPostgres, dMySQL,
			"INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = w.n + VALUES(n)"},
		{"values read before they are assigned", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = 1, m = w.n", dPostgres, dMariaDB,
			"INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE m = w.n, n = 1"},
		{"condition", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = excluded.n, m = 2 WHERE n > 1", dSQLite, dMySQL,
			"INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE m = CASE WHEN n > 1 THEN 2 ELSE m END, n = CASE WHEN n > 1 THEN VALUES(n) ELSE n END"},
		{"nothing", "INSERT INTO w (n, k) SELECT a, b FROM s ON CONFLICT (k) DO NOTHING", dPostgres, dMySQL,
			"INSERT INTO w (n, k) SELECT a, b FROM s ON DUPLICATE KEY UPDATE k = w.k"},
		{"table alias", "INSERT INTO w AS u (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = u.n + 1", dPostgres, dMySQL,
			"INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = w.n + 1"},
		{"merge", "INSERT INTO w (k, n) VALUES (1, 5), (2, 6) ON CONFLICT (k) DO UPDATE SET n = EXCLUDED.n WHERE w.n > 1", dPostgres, dSnowflake,
			"MERGE INTO w USING (SELECT 1 AS k, 5 AS n UNION ALL SELECT 2 AS k, 6 AS n) excluded ON w.k = excluded.k WHEN MATCHED AND w.n > 1 THEN UPDATE SET n = EXCLUDED.n WHEN NOT MATCHED THEN INSERT (k, n) VALUES (excluded.k, excluded.n)"},
		{"merge locks", "INSERT INTO w (key, n) VALUES (1, 5) ON CONFLICT (key) DO UPDATE SET n = n + 1", dSQLite, dSQLServer,
			"MERGE INTO w WITH (HOLDLOCK) USING (SELECT 1 AS [key], 5 AS n) excluded ON w.[key] = excluded.[key] WHEN MATCHED THEN UPDATE SET n = w.n + 1 WHEN NOT MATCHED THEN INSERT ([key], n) VALUES (excluded.[key], excluded.n);"},
		{"merge drops a key set to itself", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET k = EXCLUDED.k, n = 1 WHERE w.n > 1", dPostgres, dOracle,
			"MERGE INTO w USING (SELECT 1 AS k, 5 AS n FROM DUAL) excluded ON (w.k = excluded.k) WHEN MATCHED THEN UPDATE SET n = 1 WHERE w.n > 1 WHEN NOT MATCHED THEN INSERT (k, n) VALUES (excluded.k, excluded.n)"},
		{"merge keeps a keyword bare", "INSERT INTO w (key, n) VALUES (1, 5) ON CONFLICT (key) DO NOTHING", dPostgres, dOracle,
			"MERGE INTO w USING (SELECT 1 AS key, 5 AS n FROM DUAL) excluded ON (w.key = excluded.key) WHEN NOT MATCHED THEN INSERT (key, n) VALUES (excluded.key, excluded.n)"},
		{"merge of defaults", "INSERT INTO w (k, n) VALUES (1, DEFAULT) ON CONFLICT (k) DO NOTHING", dPostgres, dBigQuery,
			"MERGE INTO w USING (SELECT 1 AS k) excluded ON w.k = excluded.k WHEN NOT MATCHED THEN INSERT (k) VALUES (excluded.k)"},
		{"merge of groups by position", "INSERT INTO w (k, n) SELECT a, SUM(b) FROM s GROUP BY 1 ON CONFLICT (k) DO UPDATE SET n = excluded.n", dPostgres, dSnowflake,
			"MERGE INTO w USING (SELECT a AS k, SUM(b) AS n FROM s GROUP BY 1) excluded ON w.k = excluded.k WHEN MATCHED THEN UPDATE SET n = excluded.n WHEN NOT MATCHED THEN INSERT (k, n) VALUES (excluded.k, excluded.n)"},
		{"no key to name", "INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = n + VALUES(n)", dMySQL, dSQLite,
			"INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT DO UPDATE SET n = n + excluded.n"},
		{"select before ON", "INSERT INTO w (k, n) SELECT a, b FROM s ON DUPLICATE KEY UPDATE n = VALUES(n)", dMySQL, dSQLite,
			"INSERT INTO w (k, n) SELECT a, b FROM s WHERE TRUE ON CONFLICT DO UPDATE SET n = excluded.n"},
		{"set syntax", "INSERT INTO w SET k = 1, n = 5 ON DUPLICATE KEY UPDATE n = 6", dMariaDB, dSQLite,
			"INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT DO UPDATE SET n = 6"},
		{"set syntax alone", "INSERT INTO w SET k = 1, n = 5", dMySQL, dPostgres, "INSERT INTO w (k, n) VALUES (1, 5)"},
		{"key from the script", table + "INSERT INTO w (k, n) VALUES (1, 5) AS r (a, b) ON DUPLICATE KEY UPDATE n = n + r.b", dMySQL, dPostgres,
			table + "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = w.n + excluded.n"},
		{"unused generated key", "CREATE TABLE w (id INT AUTO_INCREMENT PRIMARY KEY, k INT UNIQUE, n INT);\nINSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = 6", dMySQL, dSQLServer,
			"CREATE TABLE w (id INT IDENTITY(1,1) PRIMARY KEY, k INT UNIQUE, n INT);\nMERGE INTO w WITH (HOLDLOCK) USING (SELECT 1 AS k, 5 AS n) excluded ON w.k = excluded.k WHEN MATCHED THEN UPDATE SET n = 6 WHEN NOT MATCHED THEN INSERT (k, n) VALUES (excluded.k, excluded.n);"},
	} {
		t.Run(c.name, func(t *testing.T) { wantTranspiled(t, c.sql, c.from, c.to, c.want) })
	}
}

func TestTranslateUpsertRefused(t *testing.T) {
	const two = "CREATE TABLE w (k INT PRIMARY KEY, e INT UNIQUE, n INT);\n"
	for _, c := range []struct {
		name, sql string
		from, to  keywords.SQLDialect
		construct string
	}{
		{"unknown key", "INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = 6", dMySQL, dPostgres, "ON DUPLICATE KEY UPDATE without a known unique key"},
		{"two keys", two + "INSERT INTO w (k, e, n) VALUES (1, 5, 1) ON DUPLICATE KEY UPDATE n = 6", dMySQL, dPostgres, "ON DUPLICATE KEY UPDATE without a known unique key"},
		{"dropped table", "CREATE TABLE w (k INT PRIMARY KEY, n INT); DROP TABLE w; INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = 6", dMySQL, dPostgres, "ON DUPLICATE KEY UPDATE without a known unique key"},
		{"another key reacts", two + "INSERT INTO w (k, e, n) VALUES (1, 5, 1) ON CONFLICT (k) DO UPDATE SET n = 6", dPostgres, dMySQL, "ON CONFLICT with another unique key"},
		{"new value read in MySQL", "INSERT INTO w (k, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = n + 1, m = n", dMySQL, dSQLite, "ON DUPLICATE KEY UPDATE that reads n after assigning it"},
		{"swap", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET n = w.m, m = w.n", dPostgres, dMySQL, "ON CONFLICT whose assignments read each other's columns"},
		{"partial index", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) WHERE n > 0 DO NOTHING", dPostgres, dMySQL, "ON CONFLICT (key) WHERE"},
		{"expression", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (lower(k)) DO NOTHING", dPostgres, dSnowflake, "ON CONFLICT on an expression"},
		{"rows may repeat", "INSERT INTO w (k, n) SELECT a, b FROM s ON CONFLICT (k) DO NOTHING", dPostgres, dSQLServer, "ON CONFLICT of rows that may repeat a key"},
		{"rows repeat", "CREATE TABLE w (k INT PRIMARY KEY, n INT); INSERT INTO w (k, n) VALUES (1, 5), (1, 6) ON DUPLICATE KEY UPDATE n = 6", dMySQL, dPostgres, "ON DUPLICATE KEY UPDATE of rows that may repeat a key"},
		{"key not inserted", "INSERT INTO w (n) VALUES (5) ON CONFLICT (k) DO NOTHING", dPostgres, dOracle, "ON CONFLICT whose key column k is not in the column list"},
		{"key changed in Oracle", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO UPDATE SET k = 9", dPostgres, dOracle, "ON CONFLICT that changes the key column k"},
		{"no column list", "INSERT INTO w VALUES (1, 5) ON CONFLICT (k) DO NOTHING", dPostgres, dSnowflake, "ON CONFLICT without a column list"},
		{"Redshift", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO NOTHING", dPostgres, dRedshift, "ON CONFLICT"},
		{"ClickHouse", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO NOTHING", dPostgres, dClickHouse, "ON CONFLICT"},
		{"returning", "INSERT INTO w (k, n) VALUES (1, 5) ON CONFLICT (k) DO NOTHING RETURNING n", dPostgres, dMariaDB, "ON CONFLICT DO NOTHING or WHERE with RETURNING"},
		{"column of the SELECT", "INSERT INTO w (k, n) SELECT a, b FROM s ON DUPLICATE KEY UPDATE n = s.b", dMySQL, dSQLite, "ON DUPLICATE KEY UPDATE that reads b"},
	} {
		t.Run(c.name, func(t *testing.T) { wantRefusal(t, c.sql, c.from, c.to, c.construct) })
	}
}

func TestDerivedTableAlias(t *testing.T) {
	const sql = "SELECT * FROM (SELECT a FROM (SELECT * FROM t) WHERE a > 1) WHERE a < 3"
	wantTranspiled(t, sql, dOracle, dMySQL, "SELECT * FROM (SELECT a FROM (SELECT * FROM t) derived_2 WHERE a > 1) derived_1 WHERE a < 3")
	wantTranspiled(t, sql, dOracle, dSnowflake, sql)
	wantRefusal(t, "SELECT * FROM (SELECT a + 1 FROM t)", dOracle, dSQLServer, "derived table with a column that has no name")
	wantTranspiled(t, "MERGE INTO s USING x ON s.key = x.key WHEN NOT MATCHED THEN INSERT (key) VALUES (x.key)", dPostgres, dSQLServer,
		"MERGE INTO s USING x ON s.[key] = x.[key] WHEN NOT MATCHED THEN INSERT ([key]) VALUES (x.[key]);")
	wantRefusal(t, "MERGE INTO s USING x ON s.a = x.a WHEN MATCHED THEN UPDATE SET level = 1", dPostgres, dOracle, "unquoted name level")
}
