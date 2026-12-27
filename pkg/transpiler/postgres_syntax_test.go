// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import "testing"

// These forms pass GoSQLX's target reparse but fail PostgreSQL's grammar.
func TestTranspilePostgresSyntax(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "MariaDB CONVERT type argument", from: dMariaDB, to: dPostgres,
			sql: "SELECT CONVERT(name, CHAR(50)) FROM orders", refusal: "CONVERT"},
		{name: "MySQL CONVERT decimal", from: dMySQL, to: dPostgres,
			sql: "SELECT convert(v, decimal(8, 2)) FROM t", refusal: "CONVERT"},
		{name: "MySQL nested comma join", from: dMySQL, to: dPostgres,
			sql: "SELECT * FROM a LEFT JOIN (b, c) ON a.id = b.id", refusal: "parenthesized table list"},
		{name: "MariaDB comma after explicit join", from: dMariaDB, to: dPostgres,
			sql: "SELECT * FROM a LEFT JOIN (b CROSS JOIN c, d) ON a.id = b.id", refusal: "parenthesized table list"},
		{name: "MySQL display width", from: dMySQL, to: dPostgres,
			sql: "CREATE TABLE t (id int(11))", refusal: "display width"},
		{name: "MariaDB added column", from: dMariaDB, to: dPostgres,
			sql: "ALTER TABLE t ADD COLUMN v BIGINT(20)", refusal: "display width"},
		{name: "Oracle length semantics", from: dOracle, to: dPostgres,
			sql: "CREATE TABLE t (v VARCHAR2(50 CHAR))", refusal: "length unit"},
		{name: "Oracle byte length", from: dOracle, to: dPostgres,
			sql: "CREATE TABLE t (v CHAR(4 BYTE))", refusal: "length unit"},
		{name: "Oracle cycle mark", from: dOracle, to: dPostgres,
			sql: "WITH x (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM x) CYCLE n SET flag TO 'Y' DEFAULT 'N' SELECT * FROM x", refusal: "CYCLE"},
		{name: "SQLite time", from: dSQLite, to: dPostgres,
			sql: "SELECT time('now')", refusal: "time()"},
		// Retargeting drops these optional SQLite delimiters, leaving
		// bare time('now'), which PostgreSQL cannot parse.
		{name: "SQLite time with optional delimiters", from: dSQLite, to: dPostgres,
			sql: `SELECT "time"('now')`, refusal: "time()"},
		{name: "SQLite unsigned column", from: dSQLite, to: dPostgres,
			sql: "CREATE TABLE t (v smallint unsigned)", refusal: "UNSIGNED"},

		{name: "plain cast", from: dMariaDB, to: dPostgres,
			sql: "SELECT CAST(name AS CHAR(50)) FROM orders", want: "SELECT CAST(name AS CHAR(50)) FROM orders"},
		{name: "ordinary function argument", from: dMySQL, to: dPostgres,
			sql: "SELECT CONVERT(x, f(5))", want: "SELECT CONVERT(x, f(5))"},
		{name: "explicit nested join", from: dMySQL, to: dPostgres,
			sql: "SELECT * FROM a LEFT JOIN (b CROSS JOIN c) ON a.id = b.id", want: "SELECT * FROM a LEFT JOIN (b CROSS JOIN c) ON a.id = b.id"},
		{name: "top level comma join", from: dMySQL, to: dPostgres,
			sql: "SELECT * FROM a, b", want: "SELECT * FROM a, b"},
		{name: "precision and scale", from: dMySQL, to: dPostgres,
			sql: "CREATE TABLE t (id INT, v DECIMAL(10, 2))", want: "CREATE TABLE t (id INT, v DECIMAL(10, 2))"},
		{name: "rewritten tinyint", from: dMySQL, to: dPostgres,
			sql: "CREATE TABLE t (v TINYINT(1))", want: "CREATE TABLE t (v BOOLEAN)"},
		{name: "plain character length", from: dOracle, to: dPostgres,
			sql: "CREATE TABLE t (v CHAR(8))", want: "CREATE TABLE t (v CHAR(8))"},
		{name: "cycle path", from: dOracle, to: dPostgres,
			sql: "WITH x (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM x) CYCLE n SET flag USING path SELECT * FROM x", want: "WITH x (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM x) CYCLE n SET flag USING path SELECT * FROM x"},
		{name: "qualified time", from: dSQLite, to: dPostgres,
			sql: "SELECT s.time('now')", want: "SELECT s.time('now')"},
		{name: "time type", from: dSQLite, to: dPostgres,
			sql: "CREATE TABLE t (v TIME, n SMALLINT)", want: "CREATE TABLE t (v TIME, n SMALLINT)"},
		{name: "other target", from: dMySQL, to: dMariaDB,
			sql: "CREATE TABLE t (id INT(11))", want: "CREATE TABLE t (id INT(11))"},
	})
}
