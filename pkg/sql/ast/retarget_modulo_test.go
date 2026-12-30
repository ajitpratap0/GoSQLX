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

package ast_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// RetargetOperators gives each target its modulo spelling (#1051). One case
// per rewrite path of retarget_operators.go; pkg/transpiler holds the full
// source x target matrices.
func TestRetargetOperatorsModulo(t *testing.T) {
	const (
		generic    = keywords.DialectGeneric
		pg         = keywords.DialectPostgreSQL
		mysql      = keywords.DialectMySQL
		mariadb    = keywords.DialectMariaDB
		sqlserver  = keywords.DialectSQLServer
		oracle     = keywords.DialectOracle
		sqlite     = keywords.DialectSQLite
		snowflake  = keywords.DialectSnowflake
		clickhouse = keywords.DialectClickHouse
		redshift   = keywords.DialectRedshift
		bigquery   = keywords.DialectBigQuery
	)
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		in, want string
	}{
		// % and the MOD operator become MOD(x, n) for Oracle (NULLIF divisor
		// unless it cannot be zero) and BigQuery (divisor kept).
		{pg, oracle, "SELECT a % 3, a % -3, a % (3), a % b, a % 0, a % 2.5 FROM t",
			"SELECT MOD(a, 3), MOD(a, -3), MOD(a, (3)), MOD(a, NULLIF(b, 0)), MOD(a, NULLIF(0, 0)), MOD(a, NULLIF(2.5, 0)) FROM t"},
		{generic, oracle, "SELECT a % 3 * 2 + 1 FROM t WHERE a % 2 = 0", "SELECT MOD(a, 3) * 2 + 1 FROM t WHERE MOD(a, 2) = 0"},
		{mysql, oracle, "SELECT a MOD b FROM t", "SELECT MOD(a, NULLIF(b, 0)) FROM t"},
		{pg, bigquery, "SELECT a % b % 4 FROM t", "SELECT MOD(MOD(a, b), 4) FROM t"},
		// The MOD operator becomes % where only MySQL, MariaDB and ClickHouse
		// have it, and stays within that family.
		{mysql, pg, "SELECT a MOD b, 2 * a MOD 3, a MOD (b + 1) FROM t", "SELECT a % b, 2 * a % 3, a % (b + 1) FROM t"},
		{mariadb, sqlserver, "SELECT -7 MOD 3 FROM t", "SELECT -7 % 3 FROM t"},
		{clickhouse, mysql, "SELECT a MOD b FROM t", "SELECT a MOD b FROM t"},
		{mysql, mariadb, "SELECT a MOD b FROM t", "SELECT a MOD b FROM t"},
		{mysql, clickhouse, "SELECT a MOD b FROM t", "SELECT a MOD b FROM t"},
		// SQLite's % converts its operands to INTEGER in each target's terms;
		// integer literals, signed or parenthesized, and a nested % need none.
		{sqlite, pg, "SELECT a % b, -7 % 2, (7) % +2, (a % b) % 2, NULL % a FROM t",
			"SELECT (a - a % 1) % (b - b % 1), -7 % 2, (7) % +2, ((a - a % 1) % (b - b % 1)) % 2, NULL % (a - a % 1) FROM t"},
		{sqlite, generic, "SELECT a * 2 % CAST(b AS REAL) FROM t", "SELECT ((a * 2) - (a * 2) % 1) % (CAST(b AS REAL) - CAST(b AS REAL) % 1) FROM t"},
		// Operands SQLite always computes as INTEGER need no conversion.
		{sqlite, pg, "SELECT abs(length(b)) % 100, length(a) % 2, CAST(a AS INTEGER) % -(2), ABS(a) % 2 FROM t",
			"SELECT abs(length(b)) % 100, length(a) % 2, CAST(a AS INTEGER) % -(2), (ABS(a) - ABS(a) % 1) % 2 FROM t"},
		{sqlite, mysql, "SELECT a % 3 * 2 FROM t", "SELECT TRUNCATE(a, 0) % 3 * 2 FROM t"},
		{sqlite, sqlserver, "SELECT (a + 1) % b FROM t", "SELECT ROUND((a + 1), 0, 1) % ROUND(b, 0, 1) FROM t"},
		{sqlite, clickhouse, "SELECT a % b FROM t", "SELECT toInt64(a) % toInt64(b) FROM t"},
		{sqlite, snowflake, "SELECT a % b FROM t", "SELECT TRUNC(a) % TRUNC(b) FROM t"},
		{sqlite, redshift, "SELECT a % b FROM t", "SELECT TRUNC(a) % TRUNC(b) FROM t"},
		{sqlite, oracle, "SELECT a % b, 7 % 2 FROM t", "SELECT MOD(TRUNC(a), NULLIF(TRUNC(b), 0)), MOD(7, 2) FROM t"},
		{sqlite, bigquery, "SELECT a % 3 FROM t", "SELECT MOD(TRUNC(CAST(a AS NUMERIC)), 3) FROM t"},
		{sqlite, sqlite, "SELECT a % b FROM t", "SELECT a % b FROM t"},
		{pg, sqlite, "SELECT a % b FROM t", "SELECT a % b FROM t"},
		// ClickHouse modulo(x, n) is its % operator under another name.
		{clickhouse, pg, "SELECT modulo(a, 3), modulo(a + 1, b) * 2, 2 * modulo(a, b) FROM t",
			"SELECT a % 3, ((a + 1) % b) * 2, 2 * (a % b) FROM t"},
		{clickhouse, oracle, "SELECT modulo(a, b) FROM t", "SELECT MOD(a, NULLIF(b, 0)) FROM t"},
		{clickhouse, bigquery, "SELECT modulo(a, b) FROM t", "SELECT MOD(a, b) FROM t"},
		{clickhouse, pg, "SELECT MODULO(a, b), modulo(a) FROM t", "SELECT MODULO(a, b), modulo(a) FROM t"},
		{pg, mysql, "SELECT modulo(a, b) FROM t", "SELECT modulo(a, b) FROM t"},
		// SQL Server has no MOD function: MOD(x, n) becomes a grouped %.
		{pg, sqlserver, "SELECT MOD(a + 1, b - 2), -MOD(a, b), MOD(MOD(a, b), c) FROM t",
			"SELECT (a + 1) % (b - 2), -(a % b), a % b % c FROM t"},
		{pg, sqlserver, "SELECT MOD(DISTINCT a, b), MOD(a, b, c) FROM t", "SELECT MOD(DISTINCT a, b), MOD(a, b, c) FROM t"},
		// A MOD call sent to Oracle gets the NULLIF divisor.
		{pg, oracle, "SELECT MOD(a, 3), MOD(a, b), MOD(a, NULLIF(b, 0)) FROM t",
			"SELECT MOD(a, 3), MOD(a, NULLIF(b, 0)), MOD(a, NULLIF(b, 0)) FROM t"},
		{pg, mysql, "SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"},
		// Oracle's MOD(x, 0) = x is written out for the other engines.
		{oracle, pg, "SELECT MOD(a, b), MOD(a, 3), MOD(a, -(3)), MOD(a, 00) FROM t",
			"SELECT CASE WHEN b = 0 THEN a ELSE MOD(a, NULLIF(b, 0)) END, MOD(a, 3), MOD(a, -(3)), CASE WHEN 00 = 0 THEN a ELSE MOD(a, NULLIF(00, 0)) END FROM t"},
		{oracle, sqlserver, "SELECT -MOD(a + 1, b * 2), MOD(a, NULLIF(b, 0)) FROM t",
			"SELECT -CASE WHEN b * 2 = 0 THEN a + 1 ELSE (a + 1) % NULLIF(b * 2, 0) END, a % NULLIF(b, 0) FROM t"},
		{oracle, oracle, "SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"},
	} {
		got, err := transpiler.Transpile(tc.in, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s %q\n got  %q, %v\n want %q", tc.from, tc.to, tc.in, got, err, tc.want)
		}
	}
}

// Translations that cannot be exact are refused: SQLite's reading of a text
// operand, and a rewrite that writes an operand twice when the operand may
// give a different value each time, or would copy a rewrite nested in it.
func TestRetargetOperatorsModuloRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		in, want string
	}{
		{keywords.DialectSQLite, keywords.DialectPostgreSQL, "SELECT '12abc' % 5 FROM t", "text operand"},
		{keywords.DialectSQLite, keywords.DialectSQLServer, "SELECT a % -('2') FROM t", "text operand"},
		{keywords.DialectSQLite, keywords.DialectOracle, "SELECT a % '2' FROM t", "text operand"},
		{keywords.DialectSQLite, keywords.DialectPostgreSQL, "SELECT (random() / 3.0) % 2 FROM t", "evaluating the operand twice"},
		{keywords.DialectSQLite, keywords.DialectPostgreSQL, "SELECT a % (CASE WHEN b > 0 THEN b END) FROM t", "evaluating the operand twice"},
		{keywords.DialectSQLite, keywords.DialectPostgreSQL, "SELECT a % (" + strings.Repeat("b + ", 40) + "1) FROM t", "evaluating the operand twice"},
		{keywords.DialectOracle, keywords.DialectPostgreSQL, "SELECT MOD(a, (SELECT COUNT(*) FROM v)) FROM t", "evaluating x and n twice"},
		{keywords.DialectOracle, keywords.DialectMySQL, "SELECT MOD(ROUND(a) + f(b), b) FROM t", "evaluating x and n twice"},
		{keywords.DialectOracle, keywords.DialectSQLServer, "SELECT MOD(MOD(a, b), c) FROM t", "evaluating x and n twice"},
		{keywords.DialectOracle, keywords.DialectPostgreSQL, "SELECT MOD(a, SUM(b) OVER ()) FROM t", "evaluating x and n twice"},
	} {
		got, err := transpiler.Transpile(tc.in, tc.from, tc.to)
		var uc *transpiler.UnsupportedConstructError
		if !errors.As(err, &uc) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s -> %s %q = %q, %v; want an UnsupportedConstructError containing %q", tc.from, tc.to, tc.in, got, err, tc.want)
		}
	}
	// Deterministic functions, casts and operators may be written twice.
	got, err := transpiler.Transpile("SELECT ABS(a) % COALESCE(b, 1) FROM t", keywords.DialectSQLite, keywords.DialectPostgreSQL)
	if want := "SELECT (ABS(a) - ABS(a) % 1) % (COALESCE(b, 1) - COALESCE(b, 1) % 1) FROM t"; err != nil || got != want {
		t.Errorf("deterministic operands = %q, %v; want %q", got, err, want)
	}
}

// Without a named source (the formatter's dialect pass) modulo is kept: the
// rewrites translate between engines and need to know the source.
func TestRetargetOperatorsModuloNeedsSource(t *testing.T) {
	mod := &ast.BinaryExpression{Left: &ast.Identifier{Name: "a"}, Operator: "%", Right: &ast.Identifier{Name: "b"}}
	call := &ast.FunctionCall{Name: "MOD", Arguments: []ast.Expression{&ast.Identifier{Name: "a"}, &ast.Identifier{Name: "b"}}}
	stmt := &ast.SelectStatement{Columns: []ast.Expression{mod, call}}
	if err := ast.RetargetOperators(stmt, "", "oracle"); err != nil {
		t.Fatal(err)
	}
	if stmt.Columns[0] != ast.Expression(mod) || stmt.Columns[1] != ast.Expression(call) {
		t.Fatalf("modulo rewritten without a source: %#v", stmt.Columns)
	}
	if mod.Operator != "%" || len(call.Arguments) != 2 {
		t.Fatalf("modulo changed in place: %#v %#v", mod, call)
	}
}
