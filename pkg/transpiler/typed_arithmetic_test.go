// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

const arithmeticSchema = `
CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(50), email VARCHAR(50), dept INT, salary DECIMAL(10,2), manager_id INT, created_at TIMESTAMP, active BOOLEAN);
CREATE TABLE orders (id INT PRIMARY KEY, user_id INT, amount DECIMAL(10,2), status VARCHAR(20), ordered_on DATE, qty INT);
CREATE TABLE nums (k INT, a INT, b INT, f DOUBLE, s TEXT);`

func wantWithSchema(t *testing.T, schema, sql string, from, to keywords.SQLDialect, want string) {
	t.Helper()
	got, err := TranspileWithOptions(sql, from, to, Options{Schema: schema})
	if err != nil || got != want {
		t.Errorf("%s to %s for %q got %q, %v, want %q", from, to, sql, got, err, want)
	}
}

func TestSchemaDivisionPairs(t *testing.T) {
	const sql = "SELECT a / b FROM nums"
	dialects := []struct {
		d         keywords.SQLDialect
		truncates bool
	}{
		{dPostgres, true}, {dSQLServer, true}, {dSQLite, true}, {dRedshift, true},
		{dMySQL, false}, {dMariaDB, false}, {dOracle, false}, {dSnowflake, false}, {dClickHouse, false}, {dBigQuery, false},
	}
	for _, from := range dialects {
		for _, to := range dialects {
			want := sql
			switch {
			case from.truncates && !to.truncates:
				switch to.d {
				case dBigQuery:
					want = "SELECT DIV(a, b) FROM nums"
				case dOracle, dSnowflake:
					want = "SELECT TRUNC(a / b) FROM nums"
				default:
					want = "SELECT a DIV b FROM nums"
				}
			case !from.truncates && to.truncates:
				want = "SELECT a * 1.0 / b FROM nums"
			}
			wantWithSchema(t, arithmeticSchema, sql, from.d, to.d, want)
		}
	}
}

func TestSchemaDivision(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dMySQL, dPostgres, "SELECT SUM(qty) / COUNT(*) FROM orders", "SELECT SUM(qty) * 1.0 / COUNT(*) FROM orders"},
		{dSQLServer, dMySQL, "SELECT AVG(qty) / COUNT(*) FROM orders", "SELECT AVG(qty) DIV COUNT(*) FROM orders"},
		{dRedshift, dMySQL, "SELECT AVG(qty) / COUNT(*) FROM orders", "SELECT AVG(qty) DIV COUNT(*) FROM orders"},
		{dSQLite, dMySQL, "SELECT AVG(qty) / COUNT(*) FROM orders", "SELECT AVG(qty) / COUNT(*) FROM orders"},
		{dPostgres, dMySQL, "SELECT SUM(qty) / COUNT(*) FROM orders", "SELECT SUM(qty) DIV COUNT(*) FROM orders"},
		{dPostgres, dMySQL, "SELECT MIN(a) / MAX(b), AVG(a) / b, ROUND(a) / b FROM nums", "SELECT MIN(a) DIV MAX(b), AVG(a) / b, ROUND(a) / b FROM nums"},
		{dPostgres, dMySQL, "SELECT a / -b, a % b / k, (a + b) / k, CAST(s AS INT) / b FROM nums", "SELECT a DIV -b, a % b DIV k, (a + b) DIV k, CAST(s AS SIGNED) DIV b FROM nums"},
		{dPostgres, dMySQL, "SELECT COALESCE(a, 0) / NULLIF(b, 0), LENGTH(s) / b, ROW_NUMBER() OVER () / b FROM nums", "SELECT COALESCE(a, 0) DIV NULLIF(b, 0), CHAR_LENGTH(s) DIV b, ROW_NUMBER() OVER () DIV b FROM nums"},
		{dPostgres, dMySQL, "SELECT CASE WHEN a > 0 THEN a ELSE b END / k FROM nums", "SELECT CASE WHEN a > 0 THEN a ELSE b END DIV k FROM nums"},
		{dPostgres, dMySQL, "SELECT f / b, COALESCE(a, f) / k, (a + f) / b FROM nums", "SELECT f / b, COALESCE(a, f) / k, (a + f) / b FROM nums"},
		{dPostgres, dMySQL, "SELECT \"COUNT\"(a) / b FROM nums", "SELECT `COUNT`(a) / b FROM nums"},
		{dSQLServer, dMySQL, "SELECT LENGTH(s) / b FROM nums", "SELECT LENGTH(s) / b FROM nums"},
		{dPostgres, dOracle, "SELECT a / b / k, 7 / 2 FROM nums", "SELECT TRUNC(TRUNC(a / b) / k), TRUNC(7 / 2) FROM nums"},
		{dPostgres, dBigQuery, "SELECT a / b / k FROM nums", "SELECT DIV(DIV(a, b), k) FROM nums"},
		{dMySQL, dSQLite, "SELECT (a + b) / k FROM nums", "SELECT (a + b) * 1.0 / k FROM nums"},
		{dPostgres, dMySQL, "SELECT amount / 3 FROM orders", "SELECT amount / 3 FROM orders"},
	} {
		wantWithSchema(t, arithmeticSchema, tc.sql, tc.from, tc.to, tc.want)
	}
	for _, from := range []keywords.SQLDialect{dPostgres, dSQLServer, dOracle, dSnowflake} {
		wantWithSchema(t, arithmeticSchema, "SELECT amount / 3 FROM orders", from, dSQLite, "SELECT amount * 1.0 / 3 FROM orders")
	}
	// ClickHouse cuts a decimal quotient to the scale of the dividend, and
	// SQLite may hold either operand as an integer.
	for _, from := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dSQLite, dClickHouse} {
			wantWithSchema(t, arithmeticSchema, "SELECT qty / amount, amount / amount, amount / qty FROM orders", from, to, "SELECT qty * 1.0 / amount, amount * 1.0 / amount, amount * 1.0 / qty FROM orders")
		}
	}
	for _, from := range []keywords.SQLDialect{dSQLite, dClickHouse} {
		wantWithSchema(t, "CREATE TABLE p(id INT, amount DECIMAL(10,2))", "SELECT amount * 1.0 / 3 FROM p", from, dPostgres, "SELECT amount * 1.0 / 3 FROM p")
	}
	wantWithSchema(t, "CREATE TABLE t(n BIGINT)", "SELECT SUM(n) / COUNT(*) FROM t", dPostgres, dMySQL, "SELECT SUM(n) / COUNT(*) FROM t")
}

func TestSchemaDates(t *testing.T) {
	const sql = "SELECT ordered_on + 7, ordered_on - DATE '2026-01-01', ordered_on - qty, qty + ordered_on FROM orders"
	const mysql = "SELECT DATE_ADD(ordered_on, INTERVAL 7 DAY), DATEDIFF(ordered_on, DATE '2026-01-01'), DATE_SUB(ordered_on, INTERVAL (qty) DAY), DATE_ADD(ordered_on, INTERVAL (qty) DAY) FROM orders"
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dMySQL, mysql}, {dMariaDB, mysql},
		{dSQLServer, "SELECT DATEADD(day, 7, ordered_on), DATEDIFF(day, CAST('2026-01-01' AS DATE), ordered_on), DATEADD(day, 0 - (qty), ordered_on), DATEADD(day, qty, ordered_on) FROM orders"},
		{dSQLite, "SELECT DATE(ordered_on, '+7 days'), CAST(JULIANDAY(ordered_on) - JULIANDAY('2026-01-01') AS INTEGER), DATE(ordered_on, (0 - (qty)) || ' days'), DATE(ordered_on, (qty) || ' days') FROM orders"},
	} {
		wantWithSchema(t, arithmeticSchema, sql, dPostgres, tc.to, tc.want)
	}
	wantWithSchema(t, arithmeticSchema, "SELECT ordered_on + 1 - ordered_on FROM orders", dPostgres, dMySQL, "SELECT DATEDIFF(DATE_ADD(ordered_on, INTERVAL 1 DAY), ordered_on) FROM orders")
	const diff = "SELECT ordered_on - ordered_on FROM orders"
	wantWithSchema(t, arithmeticSchema, diff, dPostgres, dBigQuery, "SELECT DATE_DIFF(ordered_on, ordered_on, DAY) FROM orders")
}

func TestSchemaRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{dBigQuery, dMySQL, "SELECT ordered_on - ordered_on FROM orders", "ordered_on - ordered_on"},
		{dPostgres, dMySQL, "SELECT ordered_on - created_at FROM orders JOIN users ON TRUE", "ordered_on - created_at"},
		{dOracle, dMySQL, "SELECT ordered_on - ordered_on FROM orders", "timestamp difference ordered_on - ordered_on"},
		{dPostgres, dSQLite, "SELECT MAX(created_at) - MIN(created_at) FROM users", "timestamp difference MAX(created_at) - MIN(created_at)"},
		{dMySQL, dPostgres, "SELECT ordered_on + qty FROM orders", "mysql date arithmetic +"},
		{dSQLite, dPostgres, "SELECT amount / 3 FROM orders", "sqlite decimal division amount / 3"},
		{dClickHouse, dMySQL, "SELECT qty / amount FROM orders", "clickhouse decimal division qty / amount"},
		{dMariaDB, dSQLite, "SELECT ordered_on - qty FROM orders", "mariadb date arithmetic -"},
	} {
		out, err := TranspileWithOptions(tc.sql, tc.from, tc.to, Options{Schema: arithmeticSchema})
		var uc *UnsupportedConstructError
		if out != "" || !errors.As(err, &uc) || uc.Construct != tc.construct || uc.Pos.Line == 0 || uc.Hint == "" || uc.Target != tc.to || uc.Output {
			t.Errorf("got %q, %v, want refusal for %s", out, err, tc.construct)
		}
	}
	_, err := TranspileWithOptions("SELECT ordered_on + qty, ordered_on - qty FROM orders", dMySQL, dPostgres, Options{Schema: arithmeticSchema})
	var several *UnsupportedConstructsError
	if !errors.As(err, &several) || len(several.Errors) != 2 || !strings.HasSuffix(several.Errors[1].Construct, "-") {
		t.Fatalf("want both date refusals, got %v", err)
	}
}
