// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSchemaTypes(t *testing.T) {
	for _, tc := range []struct {
		from keywords.SQLDialect
		typ  string
		want columnKind
	}{
		{dPostgres, "bigserial", bigintKind}, {dPostgres, "serial", wholeKind}, {dPostgres, "numeric(20,0)", decimalKind}, {dPostgres, "int[]", unknownKind},
		{dSQLServer, "[int]", wholeKind}, {dSQLServer, "datetime2(3)", datetimeKind}, {dSQLServer, "timestamp", unknownKind}, {dSQLServer, "bit", boolKind},
		{dOracle, "NUMBER(12, 0)", wholeKind}, {dOracle, "NUMBER(12)", wholeKind}, {dOracle, "NUMBER", unknownKind}, {dOracle, "NUMBER(*,0)", unknownKind}, {dOracle, "NUMBER(12,2)", decimalKind}, {dOracle, "DATE", datetimeKind},
		{dSnowflake, "NUMBER", wholeKind}, {dSnowflake, "NUMBER(10)", wholeKind}, {dSnowflake, "NUMBER(10,2)", decimalKind},
		{dMySQL, "tinyint(1)", wholeKind}, {dMariaDB, "mediumint unsigned", wholeKind},
		{dSQLite, "FLOATING POINT", wholeKind}, {dSQLite, "bigint", wholeKind}, {dSQLite, "double precision", floatKind}, {dSQLite, "date", unknownKind}, {dSQLite, "decimal(10,2)", decimalKind}, {dSQLite, "string", unknownKind}, {dSQLite, "varchar", textKind},
		{dClickHouse, "Nullable(UInt64)", wholeKind}, {dClickHouse, "LowCardinality(Nullable(String))", textKind}, {dClickHouse, "Date32", dateKind},
		{dBigQuery, "INT64", bigintKind}, {dBigQuery, "FLOAT64", floatKind}, {dBigQuery, "BIGNUMERIC", decimalKind},
		{dRedshift, "int2", wholeKind}, {dRedshift, "timestamp with time zone", datetimeKind},
	} {
		if got := declaredKind(tc.typ, tc.from); got != tc.want {
			t.Errorf("%s %s got %d, want %d", tc.from, tc.typ, got, tc.want)
		}
	}
}

func TestSchemaScope(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT o.qty / n.b FROM orders o JOIN nums n ON n.k = o.id", "SELECT o.qty DIV n.b FROM orders o INNER JOIN nums n ON n.k = o.id"},
		{"SELECT x.a / x.b FROM (SELECT a, b FROM nums) x", "SELECT x.a DIV x.b FROM (SELECT a, b FROM nums) x"},
		{"SELECT a / b FROM (SELECT a, b FROM nums UNION ALL SELECT a, b FROM nums) x", "SELECT a DIV b FROM (SELECT a, b FROM nums UNION ALL SELECT a, b FROM nums) x"},
		{"SELECT a / b FROM (SELECT a, b FROM nums UNION ALL SELECT f, b FROM nums) x", "SELECT a / b FROM (SELECT a, b FROM nums UNION ALL SELECT f, b FROM nums) x"},
		{"SELECT a / b FROM (SELECT * FROM nums) x", "SELECT a DIV b FROM (SELECT * FROM nums) x"},
		{"WITH c AS (SELECT a AS p, b AS q FROM nums) SELECT p / q FROM c", "WITH c AS (SELECT a AS p, b AS q FROM nums) SELECT p DIV q FROM c"},
		{"WITH c(p,q) AS (SELECT a,b FROM nums) SELECT p / q FROM c", "WITH c (p, q) AS (SELECT a, b FROM nums) SELECT p DIV q FROM c"},
		{"WITH RECURSIVE c(a,b) AS (SELECT a,b FROM nums UNION ALL SELECT a,b FROM c) SELECT a / b FROM c", "WITH RECURSIVE c (a, b) AS (SELECT a, b FROM nums UNION ALL SELECT a, b FROM c) SELECT a / b FROM c"},
		{"SELECT (SELECT n.a / qty FROM orders) FROM nums n", "SELECT (SELECT n.a DIV qty FROM orders) FROM nums n"},
		{"SELECT (SELECT a / b FROM users) FROM nums", "SELECT (SELECT a DIV b FROM users) FROM nums"},
		{"SELECT (SELECT a / b FROM missing) FROM nums", "SELECT (SELECT a / b FROM missing) FROM nums"},
		{"SELECT a / b FROM nums n, nums m", "SELECT a / b FROM nums n, nums m"},
		{"SELECT a / b FROM nums n, missing m", "SELECT a / b FROM nums n, missing m"},
		{"SELECT n.a / n.b FROM nums n, missing m", "SELECT n.a DIV n.b FROM nums n, missing m"},
		{"SELECT a / b FROM missing", "SELECT a / b FROM missing"},
		{"SELECT A / B FROM NuMs", "SELECT A DIV B FROM NuMs"},
		{"UPDATE nums SET a = a / b", "UPDATE nums SET a = a DIV b"},
		{"DELETE FROM nums WHERE a / b > 1", "DELETE FROM nums WHERE a DIV b > 1"},
	} {
		wantWithSchema(t, arithmeticSchema, tc.sql, dPostgres, dMySQL, tc.want)
	}
}

func TestSchemaStatements(t *testing.T) {
	const schema = "CREATE TABLE nums(a INT, b INT); SELECT 1; ALTER TABLE nums ADD COLUMN c INTEGER, DROP COLUMN b, RENAME COLUMN a TO x;"
	wantWithSchema(t, schema, "SELECT x/c, a/c, b/c FROM nums", dPostgres, dMySQL, "SELECT x DIV c, a / c, b / c FROM nums")
	const script = "SELECT a / b FROM t; CREATE TABLE t (a INT, b INT); SELECT a / b FROM t"
	wantWithSchema(t, arithmeticSchema, script, dPostgres, dMySQL, "SELECT a / b FROM t;\nCREATE TABLE t (a INT, b INT);\nSELECT a DIV b FROM t")
	wantWithSchema(t, "", script, dPostgres, dMySQL, "SELECT a / b FROM t;\nCREATE TABLE t (a INT, b INT);\nSELECT a / b FROM t")
	wantWithSchema(t, "-- Empty schema.", script, "pg", dMySQL, "SELECT a / b FROM t;\nCREATE TABLE t (a INT, b INT);\nSELECT a DIV b FROM t")
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL} {
		got, err := TranspileWithOptions("SELECT a / b FROM nums", dPostgres, to, Options{Schema: "CREATE TABLE nums ("})
		if got != "" || err == nil || !strings.HasPrefix(err.Error(), "schema: ") {
			t.Fatalf("got %q, %v, want schema parse error", got, err)
		}
	}
}

func TestSchemaUpsert(t *testing.T) {
	const sql = "INSERT INTO orders (id, qty) VALUES (10, 1) ON DUPLICATE KEY UPDATE qty = VALUES(qty)"
	const want = "INSERT INTO orders (id, qty) VALUES (10, 1) ON CONFLICT (id) DO UPDATE SET qty = excluded.qty"
	for _, schema := range []string{arithmeticSchema, "CREATE TABLE orders(id INT, qty INT); CREATE UNIQUE INDEX idx ON orders(id)"} {
		wantWithSchema(t, schema, sql, dMySQL, dPostgres, want)
	}
}
