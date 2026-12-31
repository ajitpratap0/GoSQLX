// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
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
	for _, schema := range []string{"-- Empty schema.", "\n", "SELECT 1", "CREATE UNIQUE INDEX i ON nums(a)"} {
		if got, err := TranspileWithOptions(script, "pg", dMySQL, Options{Schema: schema}); got != "" || !errors.Is(err, errNoTables) {
			t.Errorf("schema %q got %q, %v, want %v", schema, got, err, errNoTables)
		}
	}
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

// Every schema ends with a table nums whose a / b is known or not.
func TestSchemaChanges(t *testing.T) {
	const table = "CREATE TABLE nums(a INT, b INT);"
	const whole, exact = "SELECT a DIV b FROM nums", "SELECT a / b FROM nums"
	for _, tc := range []struct {
		from         keywords.SQLDialect
		schema, want string
	}{
		{dPostgres, table + "ALTER TABLE nums ALTER COLUMN a TYPE numeric", exact},
		{dPostgres, table + "ALTER TABLE ONLY public.nums ALTER COLUMN a SET DATA TYPE numeric(10,2) USING a::numeric", exact},
		{dPostgres, table + "ALTER TABLE nums ALTER COLUMN a SET DEFAULT 1", whole},
		{dPostgres, "CREATE TABLE nums(a NUMERIC, b INT); ALTER TABLE nums ALTER a TYPE bigint", whole},
		{dSQLServer, table + "ALTER TABLE nums ALTER COLUMN a DECIMAL(10,2)", exact},
		{dSQLServer, table + "ALTER TABLE dbo.nums ALTER COLUMN a BIGINT NOT NULL", whole},
		{dSQLServer, "CREATE TABLE [dbo].[nums](a INT, b INT)", whole},
		{dPostgres, table + "DROP TABLE nums", exact},
		{dPostgres, table + "DROP TABLE nums; " + table, whole},
		{dPostgres, "CREATE TABLE old(a INT, b INT); ALTER TABLE old RENAME TO nums", whole},
		{dPostgres, table + "ALTER TABLE nums RENAME TO old; CREATE TABLE nums(a NUMERIC, b INT)", exact},
		{dPostgres, table + "ALTER TABLE nums SET SCHEMA archive", exact},
		{dPostgres, "CREATE TABLE archive.nums(a INT, b INT)", exact},
		{dPostgres, "CREATE TABLE archive.nums(a INT, b INT); ALTER TABLE archive.nums SET SCHEMA public", whole},
		{dPostgres, "CREATE TABLE public.nums(a INT, b INT)", whole},
		{dPostgres, table + "CREATE TABLE IF NOT EXISTS nums(a NUMERIC, b INT)", whole},
		{dPostgres, "CREATE TABLE p(a INT, b INT); CREATE TABLE nums(LIKE p)", whole},
		{dPostgres, "CREATE TABLE p(a INT); CREATE TABLE nums(b INT) INHERITS (p)", whole},
		{dPostgres, "CREATE TABLE nums(LIKE missing)", exact},
		{dPostgres, "CREATE TABLE p(x INT, y INT); CREATE TABLE nums AS SELECT x AS a, y AS b FROM p", whole},
		{dPostgres, "CREATE TABLE p(x INT, y INT); CREATE VIEW nums(a, b) AS SELECT x, y FROM p", whole},
		{dPostgres, "\\restrict abc\n" + table + "\nCOPY nums FROM stdin;\n1\t2\n\\.\n\\unrestrict abc\n", whole},
	} {
		wantWithSchema(t, tc.schema, exact, tc.from, dMySQL, tc.want)
	}
	wantWithSchema(t, "CREATE TABLE nums(a INT, b INT)", "SELECT a / b FROM public.nums", dPostgres, dMySQL, "SELECT a DIV b FROM public.nums")
	const promoted = "SELECT a * 1.0 / b FROM nums"
	for _, tc := range []struct{ schema, want string }{
		{table + "ALTER TABLE nums MODIFY a DECIMAL(10,2)", exact},
		{table + "ALTER TABLE nums MODIFY COLUMN a BIGINT NOT NULL", promoted},
		{"CREATE TABLE nums(x DECIMAL(9,2), b INT); ALTER TABLE nums CHANGE COLUMN x a INT", promoted},
		{"CREATE TABLE old(a INT, b INT); RENAME TABLE `old` TO nums;", promoted},
		{table + "RENAME TABLE nums TO old", exact},
		{"CREATE TABLE old(a INT, b INT); CREATE TABLE nums LIKE old", promoted},
	} {
		wantWithSchema(t, tc.schema, exact, dMySQL, dPostgres, tc.want)
	}
}

func TestSchemaFunctions(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dMySQL, dPostgres, "SELECT SUM(a) / NULLIF(SUM(b), 0) FROM nums", "SELECT SUM(a) * 1.0 / NULLIF(SUM(b), 0) FROM nums"},
		{dMySQL, dPostgres, "SELECT SUM(a) / COALESCE(SUM(b), 1) FROM nums", "SELECT SUM(a) * 1.0 / COALESCE(SUM(b), 1) FROM nums"},
		{dMySQL, dPostgres, "SELECT ABS(a) / b, YEAR(ordered_on) / b, GREATEST(a, b) / b FROM nums, orders", "SELECT ABS(a) * 1.0 / b, EXTRACT(YEAR FROM ordered_on) * 1.0 / b, CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE GREATEST(a, b) END * 1.0 / b FROM nums, orders"},
		{dPostgres, dMySQL, "SELECT ABS(a) / b, MOD(a, b) / b, SIGN(a) / b, LEAST(a, b) / b FROM nums", "SELECT ABS(a) DIV b, MOD(a, b) DIV b, SIGN(a) / b, LEAST(COALESCE(a, b), COALESCE(b, a)) DIV b FROM nums"},
		{dPostgres, dMySQL, "SELECT EXTRACT(YEAR FROM ordered_on) / qty FROM orders", "SELECT EXTRACT(YEAR FROM ordered_on) / qty FROM orders"},
		{dPostgres, dMySQL, "SELECT COALESCE(amount, 0) / qty, NULLIF(amount, 0) / qty FROM orders", "SELECT COALESCE(amount, 0) / qty, NULLIF(amount, 0) / qty FROM orders"},
		{dSQLite, dPostgres, "SELECT CAST(f AS INTEGER), CAST(a AS INTEGER), CAST(s AS INTEGER) FROM nums", "SELECT CAST(TRUNC(f) AS INTEGER), CAST(a AS INTEGER), CAST(s AS INTEGER) FROM nums"},
		{dPostgres, dSQLServer, "SELECT amount::int FROM orders", "SELECT CAST(ROUND(amount, 0) AS int) FROM orders"},
	} {
		wantWithSchema(t, arithmeticSchema, tc.sql, tc.from, tc.to, tc.want)
	}
}
