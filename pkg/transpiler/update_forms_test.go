// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestUpdateFormsRows(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dPostgres, dSQLite, dSnowflake, dOracle} {
		for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dClickHouse, dRedshift, dBigQuery} {
			wantTranspiled(t, "UPDATE t SET z = 0, (a, b) = (x, y + 1), c = 2 WHERE id = 1", from, to, "UPDATE t SET z = 0, a = x, b = y + 1, c = 2 WHERE id = 1")
			wantRefusal(t, "UPDATE t SET (a, b) = (SELECT x, y FROM u)", from, to, "SET (a, b)")
			if mysqlFamily(to) {
				wantRefusal(t, "UPDATE t SET (a, b) = (b, a)", from, to, "UPDATE SET that reads a after assigning it")
				wantRefusal(t, "UPDATE t SET z = 0, (a, b) = (x, z)", from, to, "reads z")
			}
		}
	}
}

func TestUpdateFormsAntiJoin(t *testing.T) {
	const join = " LEFT JOIN u ON t.i = u.i AND u.active = 1"
	const filter = " WHERE (t.z = 1 OR t.z = 2) AND u.i IS NULL"
	const want = " WHERE NOT EXISTS (SELECT 1 FROM u WHERE t.i = u.i AND u.active = 1) AND (t.z = 1 OR t.z = 2)"
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer} {
		update := "UPDATE t" + join + " SET t.x = t.y"
		if from == dSQLServer {
			update = "UPDATE t SET t.x = t.y FROM t" + join
		}
		for _, to := range []keywords.SQLDialect{dPostgres, dSQLite, dSnowflake, dOracle, dRedshift, dBigQuery, dClickHouse} {
			wantTranspiled(t, update+filter, from, to, "UPDATE t SET x = t.y"+want)
			wantTranspiled(t, "DELETE t FROM t"+join+filter, from, to, "DELETE FROM t"+want)
			wantRefusal(t, update+" WHERE u.z IS NULL", from, to, "LEFT JOIN")
		}
	}
	wantTranspiled(t, "DELETE a FROM t a LEFT JOIN u b ON b.i = a.i WHERE b.i IS NULL", dSQLServer, dClickHouse, "DELETE FROM t WHERE NOT EXISTS (SELECT 1 FROM u b WHERE b.i = t.i)")
	for _, sql := range []string{
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i WHERE u.i IS NULL OR t.z = 0",
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i OR u.x = 1 WHERE u.i IS NULL",
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i WHERE u.i IS NOT NULL",
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i WHERE u.i IS NULL AND u.x = 1",
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i WHERE u.i IS NULL AND x = 1",
		"DELETE t FROM t LEFT JOIN u ON i = u.i WHERE u.i IS NULL",
		"DELETE t FROM t LEFT JOIN u ON t.i = u.i LEFT JOIN v ON t.i = v.i WHERE u.i IS NULL",
		"UPDATE t LEFT JOIN u ON t.i = u.i SET t.x = u.x WHERE u.i IS NULL",
		"UPDATE t LEFT JOIN u ON t.i = u.i SET t.x = y WHERE u.i IS NULL",
	} {
		wantRefusal(t, sql, dMySQL, dPostgres, "LEFT JOIN")
	}
	wantRefusal(t, "DELETE a FROM t a LEFT JOIN u t ON a.i = t.i WHERE t.i IS NULL", dMySQL, dClickHouse, "LEFT JOIN")
}

func TestUpdateFormsEmptyInsert(t *testing.T) {
	const sql = "INSERT INTO t () VALUES ()"
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dPostgres, dSQLite, dSQLServer, dRedshift} {
			wantTranspiled(t, sql, from, to, "INSERT INTO t DEFAULT VALUES")
			wantRefusal(t, sql+", ()", from, to, "() VALUES ()")
		}
		for _, to := range []keywords.SQLDialect{dBigQuery, dSnowflake, dOracle, dClickHouse} {
			wantRefusal(t, sql, from, to, "() VALUES ()")
		}
	}
}

func TestUpdateFormsSelectInto(t *testing.T) {
	wantTranspiled(t, "SELECT TOP 1 a INTO [a.b] FROM t", dSQLServer, dSQLite, `CREATE TABLE "a.b" AS SELECT a FROM t LIMIT 1`)
	const sql = "SELECT a INTO new_t FROM t WHERE b = 1"
	for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLite, dOracle, dSnowflake, dBigQuery} {
		wantTranspiled(t, sql, dSQLServer, to, "CREATE TABLE new_t AS SELECT a FROM t WHERE b = 1")
		wantRefusal(t, "SELECT a INTO #tmp FROM t", dSQLServer, to, "SELECT ... INTO")
		wantRefusal(t, "SELECT a INTO new_t FROM t UNION SELECT b FROM u", dSQLServer, to, "SELECT ... INTO")
		wantRefusal(t, "SELECT a INTO @v FROM t", dSQLServer, to, "@v")
		wantRefusal(t, "SELECT @v INTO new_t FROM t", dSQLServer, to, "@v")
		wantRefusal(t, "SELECT 1 INTO new_t", dSQLServer, to, "SELECT ... INTO")
	}
	wantRefusal(t, sql, dSQLServer, dClickHouse, "SELECT ... INTO")
	for _, to := range []keywords.SQLDialect{dPostgres, dRedshift} {
		wantTranspiled(t, sql, dSQLServer, to, sql)
	}
}
