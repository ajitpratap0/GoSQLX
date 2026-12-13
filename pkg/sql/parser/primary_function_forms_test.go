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

package parser_test

import (
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// squash upper-cases s and drops all white space, so two renderings compare
// equal when they carry the same tokens.
func squash(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(s) {
		if !unicode.IsSpace(r) {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// TestPrimaryFunctionForms covers primary expressions, postfix access and
// the special function-argument grammar. Every statement must parse, keep
// every token when rendered (no dropped text), and reparse to the same tree
// from both SQL() and the formatter output.
func TestPrimaryFunctionForms(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
	}{
		// Multi-word typed literals.
		{"pg timestamptz literal", keywords.DialectPostgreSQL, "SELECT timestamp with time zone '2024-01-01 00:00:00+00'"},
		{"pg timetz literal", keywords.DialectPostgreSQL, "SELECT time with time zone '10:00:00+00'"},
		{"pg timestamp without", keywords.DialectPostgreSQL, "SELECT timestamp without time zone '2024-01-01 00:00:00'"},
		{"generic timestamptz", keywords.DialectGeneric, "SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'"},
		{"generic time without", keywords.DialectGeneric, "SELECT TIME WITHOUT TIME ZONE '10:00:00'"},
		{"timestamp precision", keywords.DialectPostgreSQL, "SELECT timestamp(3) with time zone '2024-01-01 00:00:00+00'"},
		{"typed literal in where", keywords.DialectPostgreSQL, "SELECT a FROM t WHERE ts > TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'"},

		// Aggregate ALL qualifier and SUBSTRING SIMILAR.
		{"count all", keywords.DialectGeneric, "SELECT COUNT(ALL x) FROM t"},
		{"count all pg", keywords.DialectPostgreSQL, "SELECT COUNT(ALL x), SUM(ALL a + b) FROM t"},
		{"substring similar", keywords.DialectGeneric, "SELECT SUBSTRING(x SIMILAR 'a' ESCAPE '#') FROM t"},
		{"substring similar pg", keywords.DialectPostgreSQL, "SELECT SUBSTRING(x SIMILAR '%#\"b#\"%' ESCAPE '#') FROM t"},

		// INTERVAL <expression> <unit>.
		{"clickhouse interval expr", keywords.DialectClickHouse, "SELECT INTERVAL 1 + 1 HOUR"},
		{"mysql interval expr", keywords.DialectMySQL, "SELECT INTERVAL 1 + 1 HOUR"},
		{"mysql interval mul", keywords.DialectMySQL, "SELECT NOW() + INTERVAL n * 2 DAY FROM t"},
		{"mariadb interval sub", keywords.DialectMariaDB, "SELECT d - INTERVAL a - b MINUTE FROM t"},

		// Postfix member access on call results.
		{"clickhouse tuple elem", keywords.DialectClickHouse, "SELECT tuple(1, 2).1"},
		{"clickhouse tuple elem chain", keywords.DialectClickHouse, "SELECT arrayJoin(x).2 FROM t"},
		{"oracle member on call", keywords.DialectOracle, "SELECT value(p).name FROM t p"},
		{"oracle method on call", keywords.DialectOracle, "SELECT XMLAGG(XMLELEMENT(\"a\", x)).getclobval() FROM t"},
		{"oracle chained member", keywords.DialectOracle, "SELECT value(p).addr.city FROM t p"},
		{"sqlserver static method chain", keywords.DialectSQLServer, "SELECT geography::Point(1, 2, 4326).STDistance(g) FROM t"},
		{"sqlserver variable method", keywords.DialectSQLServer, "SELECT @x.value('(/a)[1]', 'int')"},
		{"sqlserver method on call", keywords.DialectSQLServer, "SELECT CAST(x AS xml).value('(/a)[1]', 'int') FROM t"},

		// ClickHouse map literal.
		{"clickhouse map insert", keywords.DialectClickHouse, "INSERT INTO e VALUES (1, {'k': 'v'})"},
		{"clickhouse empty map insert", keywords.DialectClickHouse, "INSERT INTO e VALUES (1, {})"},

		// MySQL ODBC escapes.
		{"odbc date", keywords.DialectMySQL, "SELECT {d '2024-01-01'}"},
		{"odbc time", keywords.DialectMySQL, "SELECT {t '10:00:00'}"},
		{"odbc timestamp", keywords.DialectMySQL, "SELECT {ts '2024-01-01 10:00:00'}"},
		{"odbc fn", keywords.DialectMySQL, "SELECT {fn NOW()}"},
		{"odbc fn args", keywords.DialectMariaDB, "SELECT {fn CONCAT('a', 'b')} FROM t"},
		{"odbc in where", keywords.DialectMySQL, "SELECT a FROM t WHERE d > {d '2024-01-01'}"},

		// JSON function clauses.
		{"mysql json_value returning", keywords.DialectMySQL, "SELECT JSON_VALUE(doc, '$.a' RETURNING SIGNED) FROM t"},
		{"mysql json_value on empty", keywords.DialectMySQL, "SELECT JSON_VALUE(doc, '$.a' RETURNING CHAR(10) DEFAULT 'x' ON EMPTY NULL ON ERROR) FROM t"},
		{"mysql json_value error", keywords.DialectMySQL, "SELECT JSON_VALUE(doc, '$.a' ERROR ON EMPTY ERROR ON ERROR) FROM t"},
		{"oracle json_query wrapper", keywords.DialectOracle, "SELECT JSON_QUERY(doc, '$.a' WITH ARRAY WRAPPER) FROM t"},
		{"oracle json_query cond wrapper", keywords.DialectOracle, "SELECT JSON_QUERY(doc, '$.a' RETURNING VARCHAR2(100) WITH CONDITIONAL ARRAY WRAPPER) FROM t"},
		{"oracle json_query without wrapper", keywords.DialectOracle, "SELECT JSON_QUERY(doc, '$.a' WITHOUT ARRAY WRAPPER EMPTY ON ERROR) FROM t"},
		{"oracle json_value returning", keywords.DialectOracle, "SELECT JSON_VALUE(doc, '$.a' RETURNING NUMBER ERROR ON ERROR) FROM t"},
		{"oracle json_arrayagg returning", keywords.DialectOracle, "SELECT JSON_ARRAYAGG(x RETURNING CLOB) FROM t"},
		{"oracle json_arrayagg order", keywords.DialectOracle, "SELECT JSON_ARRAYAGG(x ORDER BY y RETURNING CLOB) FROM t"},
		{"oracle json_objectagg returning", keywords.DialectOracle, "SELECT JSON_OBJECTAGG(k VALUE v RETURNING CLOB) FROM t"},
		{"oracle json_serialize pretty", keywords.DialectOracle, "SELECT JSON_SERIALIZE(doc PRETTY) FROM t"},
		{"oracle json_serialize returning pretty", keywords.DialectOracle, "SELECT JSON_SERIALIZE(doc RETURNING CLOB PRETTY) FROM t"},
		{"oracle json_transform", keywords.DialectOracle, "SELECT JSON_TRANSFORM(doc, SET '$.a' = 1, REMOVE '$.b') FROM t"},
		{"oracle is json", keywords.DialectOracle, "SELECT * FROM t WHERE doc IS JSON"},
		{"oracle is not json", keywords.DialectOracle, "SELECT * FROM t WHERE doc IS NOT JSON"},
		{"oracle is json options", keywords.DialectOracle, "SELECT * FROM t WHERE doc IS JSON STRICT WITH UNIQUE KEYS"},

		// Oracle AT LOCAL and TREAT.
		{"oracle at local", keywords.DialectOracle, "SELECT ts AT LOCAL FROM t"},
		{"oracle treat", keywords.DialectOracle, "SELECT TREAT(x AS t) FROM t"},
		{"oracle treat ref", keywords.DialectOracle, "SELECT TREAT(x AS REF t) FROM t"},

		// MariaDB dynamic columns and sequences.
		{"mariadb column_create", keywords.DialectMariaDB, "SELECT COLUMN_CREATE('a', 1, 'b', 'x' AS CHAR)"},
		{"mariadb column_add", keywords.DialectMariaDB, "SELECT COLUMN_ADD(d, 'a', 1 AS INTEGER)"},
		{"mariadb previous value", keywords.DialectMariaDB, "SELECT PREVIOUS VALUE FOR seq"},

		// SQL Server.
		{"sqlserver partition fn", keywords.DialectSQLServer, "SELECT $PARTITION.pf(x) FROM t"},
		{"sqlserver partition fn schema", keywords.DialectSQLServer, "SELECT $PARTITION.pf(a, b) FROM t"},
		{"sqlserver top subquery", keywords.DialectSQLServer, "SELECT TOP (SELECT 1) * FROM t"},
		{"sqlserver static member", keywords.DialectSQLServer, "SELECT geography::Point(1, 2, 4326)"},
		{"sqlserver static member args", keywords.DialectSQLServer, "SELECT hierarchyid::Parse('/1/') FROM t"},
		{"oracle json_transform handlers", keywords.DialectOracle, "SELECT JSON_TRANSFORM(doc, SET '$.a' = 1 IGNORE ON MISSING, RENAME '$.b' WITH 'c') FROM t"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := assertRoundTrip(t, tt.dialect, tt.sql)
			if got := tree.SQL(); squash(got) != squash(tt.sql) {
				t.Errorf("rendering lost or changed tokens\n in: %s\nout: %s", tt.sql, got)
			}
		})
	}
}

// TestPrimaryFunctionFormsKeepExisting pins statements the new grammar must
// not disturb: words that look like the start of a new form but are columns,
// calls or casts.
func TestPrimaryFunctionFormsKeepExisting(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
	}{
		{"timestamp column", keywords.DialectPostgreSQL, "SELECT timestamp FROM t"},
		{"timestamp function", keywords.DialectPostgreSQL, "SELECT timestamp(3) FROM t"},
		{"typed literal", keywords.DialectPostgreSQL, "SELECT TIMESTAMP '2024-01-01 00:00:00'"},
		{"count star", keywords.DialectPostgreSQL, "SELECT COUNT(*) FROM t"},
		{"count distinct", keywords.DialectPostgreSQL, "SELECT COUNT(DISTINCT x) FROM t"},
		{"all subquery", keywords.DialectPostgreSQL, "SELECT a FROM t WHERE a > ALL (SELECT b FROM u)"},
		{"interval string", keywords.DialectPostgreSQL, "SELECT INTERVAL '1 day'"},
		{"interval unit", keywords.DialectMySQL, "SELECT NOW() + INTERVAL 1 DAY"},
		{"interval call", keywords.DialectMySQL, "SELECT INTERVAL(5, 1, 10) + 1"},
		{"sqlserver cast type", keywords.DialectSQLServer, "SELECT x::varchar(10)"},
		{"pg composite field", keywords.DialectPostgreSQL, "SELECT (f(x)).a"},
		{"json_value plain", keywords.DialectMySQL, "SELECT JSON_VALUE(doc, '$.a')"},
		{"sqlserver json_value", keywords.DialectSQLServer, "SELECT JSON_VALUE(doc, '$.a')"},
		{"previous column", keywords.DialectMariaDB, "SELECT previous FROM t"},
		{"clickhouse query parameter", keywords.DialectClickHouse, "SELECT * FROM t WHERE a = {id:UInt32}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tt.sql, tt.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tt.sql, err)
			}
			ast.ReleaseAST(tree)
		})
	}
}

// TestPrimaryFunctionFormsRejected pins malformed variants that must keep
// failing: the new forms do not make their keywords free-standing.
func TestPrimaryFunctionFormsRejected(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, "SELECT TIMESTAMP WITH TIME ZONE FROM t"},
		{keywords.DialectPostgreSQL, "SELECT TIMESTAMP WITH ZONE '2024-01-01'"},
		{keywords.DialectMySQL, "SELECT {x '2024-01-01'}"},
		{keywords.DialectMySQL, "SELECT {d 5}"},
		{keywords.DialectMySQL, "SELECT {fn 1}"},
		{keywords.DialectOracle, "SELECT TREAT(x AS) FROM t"},
		{keywords.DialectOracle, "SELECT JSON_VALUE(doc, '$.a' RETURNING) FROM t"},
		{keywords.DialectOracle, "SELECT JSON_VALUE(doc, '$.a' NULL ON) FROM t"},
		{keywords.DialectOracle, "SELECT JSON_QUERY(doc, '$.a' WITH WRAPPER x) FROM t"},
		{keywords.DialectPostgreSQL, "SELECT COUNT(ALL) FROM t"},
		{keywords.DialectSQLServer, "SELECT $PARTITION.(x)"},
		{keywords.DialectPostgreSQL, "SELECT f(x).a"},
		{keywords.DialectClickHouse, "SELECT $5.00"},
		// Oracle has no TIMESTAMP WITH TIME ZONE '...' literal (ORA-00923);
		// only PostgreSQL does.
		{keywords.DialectOracle, "SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00 +00:00' FROM dual"},
		// ClickHouse reads a map literal only in INSERT ... VALUES; a query
		// writes map('a', 1) (Code 62 SYNTAX_ERROR on the engine).
		{keywords.DialectClickHouse, "SELECT {'a': 1, 'b': 2}"},
		{keywords.DialectClickHouse, "SELECT {}"},
	}
	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tt.sql, tt.dialect)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatalf("expected a parse error for %q (%s)", tt.sql, tt.dialect)
			}
		})
	}
}

// TestIntervalExpressionNestingIsLinear guards against re-parsing the operand
// of INTERVAL <expr> <unit> at every nesting level.
func TestIntervalExpressionNestingIsLinear(t *testing.T) {
	q := "1"
	for i := 0; i < 60; i++ {
		q = "INTERVAL (" + q + ") + 1 DAY"
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = parser.ParseWithDialect("SELECT "+q, keywords.DialectClickHouse)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("nested INTERVAL parse is not linear")
	}
}

// TestIntervalExpressionIsDialectGated: arithmetic INTERVAL operands are a
// MySQL, MariaDB and ClickHouse form only.
func TestIntervalExpressionIsDialectGated(t *testing.T) {
	const sql = "SELECT INTERVAL 1 + 1 HOUR"
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse} {
		if _, err := parser.ParseWithDialect(sql, d); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	if _, err := parser.ParseWithDialect(sql, keywords.DialectPostgreSQL); err == nil {
		t.Error("postgresql accepted INTERVAL 1 + 1 HOUR")
	}
}

// TestClickHouseChainedTupleElements: the lexer reads 2.1 in tuple(..).2.1 as
// one number; each part is its own element access.
func TestClickHouseChainedTupleElements(t *testing.T) {
	tree, err := parser.ParseWithDialect("SELECT tuple(1, (2, 3)).2.1", keywords.DialectClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T", tree.Statements[0])
	}
	outer, ok := sel.Columns[0].(*ast.FieldAccessExpression)
	if !ok || outer.Field != "1" {
		t.Fatalf("outer access: %#v", sel.Columns[0])
	}
	if inner, ok := outer.Expr.(*ast.FieldAccessExpression); !ok || inner.Field != "2" {
		t.Fatalf("inner access: %#v", outer.Expr)
	}
}
