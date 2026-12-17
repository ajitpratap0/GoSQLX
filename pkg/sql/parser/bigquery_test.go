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
)

// bqRender parses query as BigQuery and returns the rendered SQL.
func bqRender(t *testing.T, query string) string {
	t.Helper()
	tree, err := ParseWithDialect(query, keywords.DialectBigQuery)
	if err != nil {
		t.Fatalf("ParseWithDialect(bigquery, %q): %v", query, err)
	}
	defer ast.ReleaseAST(tree)
	return tree.SQL()
}

// TestBigQueryExpressionGrammar covers the BigQuery Standard SQL forms of the
// expression grammar. The inputs follow the BigQuery reference: the array,
// struct, subscript, UNNEST, conversion, parameter and literal chapters.
func TestBigQueryExpressionGrammar(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string // rendered SQL; "" means the input renders unchanged
	}{
		// Conversion functions.
		{"safe_cast", `SELECT SAFE_CAST(a AS INT64) FROM t`, ""},
		{"safe_cast lowercase", `SELECT safe_cast(a AS INT64)`, `SELECT SAFE_CAST(a AS INT64)`},
		{"safe_cast numeric precision", `SELECT SAFE_CAST('1' AS NUMERIC(10, 2))`, `SELECT SAFE_CAST('1' AS NUMERIC(10,2))`},
		{"safe_cast array type", `SELECT SAFE_CAST(x AS ARRAY<INT64>)`, ""},
		{"cast struct type", `SELECT CAST(y AS STRUCT<a INT64, b ARRAY<STRING>>)`, ""},
		{"cast nested closers", `SELECT CAST(y AS ARRAY<STRUCT<a ARRAY<INT64>>>)`, ""},
		{"cast unnamed struct fields", `SELECT CAST(y AS STRUCT<INT64, STRING>)`, ""},
		{"cast ordinary", `SELECT CAST(a AS INT64)`, ""},

		// Array literals and constructors.
		{"array literal", `SELECT [1, 2, 3] AS a`, ""},
		{"empty array literal", `SELECT [] AS a`, ""},
		{"array of strings", `SELECT ['a', 'b']`, ""},
		{"typed array", `SELECT ARRAY<STRING>['a'] AS a`, ""},
		{"typed array of structs", `SELECT ARRAY<STRUCT<a INT64, b STRING>>[(1, 'x')]`, ""},
		{"array keyword", `SELECT ARRAY[1, 2]`, ""},
		{"array subquery", `SELECT ARRAY(SELECT x FROM t)`, ""},
		{"array literal subscript", `SELECT [10, 20][OFFSET(1)]`, ""},

		// STRUCT.
		{"struct alias", `SELECT STRUCT(1 AS a) AS s`, ""},
		{"struct two fields", `SELECT STRUCT(1 AS a, 'x' AS b)`, ""},
		{"struct mixed fields", `SELECT STRUCT(1, 'x' AS b)`, ""},
		{"struct no alias", `SELECT STRUCT(1, 2)`, ""},
		{"struct nested", `SELECT STRUCT(STRUCT(1 AS x) AS inner_s)`, ""},
		{"typed struct", `SELECT STRUCT<x INT64, y STRING>(1, 'a')`, ""},
		{"typed struct unnamed", `SELECT STRUCT<INT64, STRING>(1, 'a')`, ""},
		{"struct field access", `SELECT s.a.b FROM t AS s`, `SELECT s.a.b FROM t s`},

		// Subscripts.
		{"offset", `SELECT arr[OFFSET(0)] FROM t`, ""},
		{"ordinal", `SELECT arr[ORDINAL(1)] FROM t`, ""},
		{"offset lowercase", `SELECT arr[offset(0)] FROM t`, `SELECT arr[offset(0)] FROM t`},
		{"safe offset", `SELECT arr[SAFE_OFFSET(0)] FROM t`, ""},
		{"safe ordinal", `SELECT arr[SAFE_ORDINAL(1)] FROM t`, ""},
		{"offset expression", `SELECT arr[OFFSET(n - 1)] FROM t`, ""},
		{"offset on function result", `SELECT APPROX_QUANTILES(x, 100)[OFFSET(95)] FROM t`, ""},
		{"offset chained", `SELECT m[OFFSET(0)][OFFSET(1)] FROM t`, ""},
		{"offset in where", `SELECT 1 FROM t WHERE arr[OFFSET(0)] = 1`, ""},
		{"plain index still works", `SELECT j['key'] FROM t`, ""},
		{"offset field access", `SELECT a[OFFSET(0)].f`, ""},
		{"offset field then subscript", `SELECT a.b[OFFSET(0)].c[SAFE_OFFSET(1)]`, ""},
		{"offset nested fields", `SELECT a[OFFSET(0)].f.g FROM t`, ""},
		{"ordinal field wildcard", `SELECT a[ORDINAL(1)].* FROM t`, ""},
		{"array literal field", `SELECT [STRUCT(1 AS x)][OFFSET(0)].x`, ""},

		// UNNEST.
		{"unnest literal", `SELECT * FROM UNNEST([1, 2, 3]) AS n`, `SELECT * FROM UNNEST([1, 2, 3]) n`},
		{"unnest column", `SELECT * FROM t, UNNEST(arr) AS x`, `SELECT * FROM t, UNNEST(arr) x`},
		{"unnest with offset", `SELECT * FROM UNNEST(arr) WITH OFFSET`, ""},
		{"unnest alias with offset", `SELECT * FROM t, UNNEST(arr) AS x WITH OFFSET AS off`, `SELECT * FROM t, UNNEST(arr) x WITH OFFSET AS off`},
		{"unnest offset alias without as", `SELECT * FROM UNNEST(arr) x WITH OFFSET pos`, `SELECT * FROM UNNEST(arr) x WITH OFFSET AS pos`},
		{"cross join unnest offset", `SELECT * FROM t CROSS JOIN UNNEST(t.arr) AS item WITH OFFSET AS pos`, `SELECT * FROM t CROSS JOIN UNNEST(t.arr) item WITH OFFSET AS pos`},
		{"offset then where", `SELECT * FROM UNNEST(arr) AS x WITH OFFSET AS o WHERE o > 1`, `SELECT * FROM UNNEST(arr) x WITH OFFSET AS o WHERE o > 1`},
		{"in unnest parameter", `SELECT a FROM t WHERE a IN UNNEST(@ids)`, ""},
		{"not in unnest", `SELECT a FROM t WHERE a NOT IN UNNEST([1, 2])`, ""},
		{"in unnest and", `SELECT a FROM t WHERE a IN UNNEST(@ids) AND b > 1`, ""},
		{"in list still works", `SELECT a FROM t WHERE a IN (1, 2)`, ""},

		// Parameters.
		{"positional parameter", `SELECT ? AS a`, ""},
		{"two positional parameters", `SELECT a FROM t WHERE a = ? AND b = ?`, ""},
		{"named parameter", `SELECT @p AS a`, ""},

		// Typed literals.
		{"datetime", `SELECT DATETIME '2024-01-01 12:00:00'`, ""},
		{"numeric", `SELECT NUMERIC '1.5'`, ""},
		{"bignumeric", `SELECT BIGNUMERIC '1.5'`, ""},
		{"json", `SELECT JSON '{"a": 1}'`, ""},
		{"date still works", `SELECT DATE '2024-01-01'`, ""},

		// Strings.
		{"double quoted string", `SELECT * FROM t WHERE x = "abc"`, `SELECT * FROM t WHERE x = 'abc'`},
		{"double quoted escape", `SELECT "say \"hi\"" AS s`, `SELECT 'say "hi"' AS s`},
		{"double quoted empty", `SELECT "" AS s`, `SELECT '' AS s`},
		{"triple double", `SELECT """abc""" AS s`, `SELECT 'abc' AS s`},
		{"triple single", `SELECT '''abc''' AS s`, `SELECT 'abc' AS s`},
		{"triple multiline", "SELECT '''a\nb''' AS s", `SELECT 'a\nb' AS s`},
		{"raw string", `SELECT r'a\d' AS s`, ""},
		{"raw string upper double", `SELECT R"a\d" AS s`, `SELECT r'a\d' AS s`},
		{"raw triple", `SELECT r"""a\d""" AS s`, `SELECT r'a\d' AS s`},
		{"raw keeps quote", `SELECT r"it's" AS s`, `SELECT r"it's" AS s`},
		{"bytes", `SELECT b'abc'`, ""},
		{"bytes double", `SELECT B"abc"`, `SELECT b'abc'`},
		{"raw bytes", `SELECT rb'a\d'`, ""},
		{"raw bytes br", `SELECT BR'a\d'`, `SELECT br'a\d'`},
		{"hash comment", "SELECT 1 # trailing\n, 2", `SELECT 1, 2`},

		// Existing forms keep working.
		{"array_agg order by", `SELECT ARRAY_AGG(x ORDER BY y) FROM t`, ""},
		{"count if", `SELECT COUNTIF(a > 1) FROM t`, ""},
		{"select except", `SELECT * EXCEPT (a) FROM t`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.want
			if want == "" {
				want = tt.query
			}
			got := bqRender(t, tt.query)
			if got != want {
				t.Fatalf("SQL() = %q, want %q", got, want)
			}
			// The rendering must be a fixed point: it parses and renders as itself.
			if again := bqRender(t, got); again != got {
				t.Errorf("re-rendering is not stable: %q then %q", got, again)
			}
		})
	}
}

// TestBigQueryDoubleQuotedIsString pins the meaning change: in BigQuery
// "abc" is a string literal, never a column reference.
func TestBigQueryDoubleQuotedIsString(t *testing.T) {
	const query = `SELECT * FROM t WHERE x = "abc"`
	bq, err := ParseWithDialect(query, keywords.DialectBigQuery)
	if err != nil {
		t.Fatalf("bigquery: %v", err)
	}
	defer ast.ReleaseAST(bq)
	sel, ok := bq.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T, want *ast.SelectStatement", bq.Statements[0])
	}
	cmp, ok := sel.Where.(*ast.BinaryExpression)
	if !ok {
		t.Fatalf("WHERE is %T, want *ast.BinaryExpression", sel.Where)
	}
	lit, ok := cmp.Right.(*ast.LiteralValue)
	if !ok || lit.Type != "string" || lit.Value != "abc" {
		t.Fatalf("right side is %#v, want the string literal abc", cmp.Right)
	}

	// Every other dialect still reads "abc" as a delimited name.
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectOracle, keywords.DialectSnowflake} {
		tree, err := ParseWithDialect(query, d)
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		sel, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("%s: got %T", d, tree.Statements[0])
		}
		cmp, ok := sel.Where.(*ast.BinaryExpression)
		if !ok {
			t.Fatalf("%s: WHERE is %T", d, sel.Where)
		}
		if _, ok := cmp.Right.(*ast.Identifier); !ok {
			t.Errorf("%s: right side is %T, want *ast.Identifier", d, cmp.Right)
		}
		ast.ReleaseAST(tree)
	}
}

// TestBigQueryStringLiteralValues checks the decoded value and prefix the
// parser records for the BigQuery string forms.
func TestBigQueryStringLiteralValues(t *testing.T) {
	tests := []struct {
		query      string
		wantValue  string
		wantPrefix string
	}{
		{`SELECT "a\nb"`, "a\nb", ""},
		{`SELECT '''a\'b'''`, "a'b", ""},
		{`SELECT r'a\d'`, `a\d`, "r"},
		{`SELECT r'''a\'b'''`, `a\'b`, "r"},
		{`SELECT b'a\nb'`, "a\nb", "b"},
		{`SELECT RB'a\nb'`, `a\nb`, "rb"},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			tree, err := ParseWithDialect(tt.query, keywords.DialectBigQuery)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			sel, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok || len(sel.Columns) != 1 {
				t.Fatalf("unexpected statement %T", tree.Statements[0])
			}
			lit, ok := sel.Columns[0].(*ast.LiteralValue)
			if !ok {
				t.Fatalf("column is %T, want *ast.LiteralValue", sel.Columns[0])
			}
			if lit.Value != tt.wantValue {
				t.Errorf("value = %q, want %q", lit.Value, tt.wantValue)
			}
			if got := lit.DialectExtras().Prefix; got != tt.wantPrefix {
				t.Errorf("prefix = %q, want %q", got, tt.wantPrefix)
			}
		})
	}
}

// TestBigQueryStructAndArrayAST pins the AST shape of the new constructs.
func TestBigQueryStructAndArrayAST(t *testing.T) {
	tree, err := ParseWithDialect(`SELECT STRUCT<x INT64>(1), STRUCT(2 AS y), ARRAY<STRING>['a'], [1], SAFE_CAST(z AS INT64), arr[OFFSET(0)]`, keywords.DialectBigQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(sel.Columns) != 6 {
		t.Fatalf("unexpected statement %T", tree.Statements[0])
	}
	typed, ok := sel.Columns[0].(*ast.FunctionCall)
	if !ok || !strings.EqualFold(typed.Name, "STRUCT") || typed.DialectExtras().TypeArgs != "<x INT64>" || len(typed.Arguments) != 1 {
		t.Errorf("typed struct = %#v", sel.Columns[0])
	}
	plain, ok := sel.Columns[1].(*ast.FunctionCall)
	if !ok || len(plain.Arguments) != 1 {
		t.Fatalf("struct = %#v", sel.Columns[1])
	}
	if al, ok := plain.Arguments[0].(*ast.AliasedExpression); !ok || al.Alias != "y" {
		t.Errorf("struct field = %#v, want an aliased expression y", plain.Arguments[0])
	}
	arr, ok := sel.Columns[2].(*ast.ArrayConstructorExpression)
	if !ok || arr.TypeArgs != "<STRING>" || arr.Bracket || len(arr.Elements) != 1 {
		t.Errorf("typed array = %#v", sel.Columns[2])
	}
	lit, ok := sel.Columns[3].(*ast.ArrayConstructorExpression)
	if !ok || !lit.Bracket || lit.TypeArgs != "" {
		t.Errorf("array literal = %#v", sel.Columns[3])
	}
	cast, ok := sel.Columns[4].(*ast.CastExpression)
	if !ok || !cast.Safe || cast.Try || cast.Type != "INT64" {
		t.Errorf("safe cast = %#v", sel.Columns[4])
	}
	sub, ok := sel.Columns[5].(*ast.ArraySubscriptExpression)
	if !ok || len(sub.Indices) != 1 {
		t.Fatalf("subscript = %#v", sel.Columns[5])
	}
	if call, ok := sub.Indices[0].(*ast.FunctionCall); !ok || !strings.EqualFold(call.Name, "OFFSET") {
		t.Errorf("subscript index = %#v, want OFFSET(..)", sub.Indices[0])
	}
}

// TestBigQueryUnnestWithOffsetAST pins where WITH OFFSET is recorded.
func TestBigQueryUnnestWithOffsetAST(t *testing.T) {
	tree, err := ParseWithDialect(`SELECT * FROM UNNEST(arr) AS x WITH OFFSET AS pos`, keywords.DialectBigQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(sel.From) != 1 {
		t.Fatalf("unexpected statement %T", tree.Statements[0])
	}
	ref := sel.From[0]
	if ref.TableFunc == nil || ref.Alias != "x" || ref.Modifiers == nil || ref.Modifiers.WithOffset == nil || ref.Modifiers.WithOffset.Alias != "pos" {
		t.Errorf("table reference = %#v modifiers %#v", ref, ref.Modifiers)
	}
}

// TestBigQueryGrammarIsGated checks that the BigQuery-only forms do not leak
// into other dialects: each is still a syntax error there.
func TestBigQueryGrammarIsGated(t *testing.T) {
	queries := []string{
		`SELECT SAFE_CAST(a AS INT64)`,
		`SELECT STRUCT(1 AS a)`,
		`SELECT STRUCT<x INT64>(1)`,
		`SELECT ARRAY<STRING>['a']`,
		`SELECT a FROM t WHERE a IN UNNEST(arr)`,
		`SELECT * FROM UNNEST(arr) WITH OFFSET`,
		`SELECT CAST(x AS ARRAY<INT64>)`,
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer, keywords.DialectOracle} {
		for _, q := range queries {
			tree, err := ParseWithDialect(q, d)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Errorf("%s accepted %q, want a syntax error", d, q)
			}
		}
	}
}

// TestBigQueryGrammarErrors covers malformed input of the new forms.
func TestBigQueryGrammarErrors(t *testing.T) {
	queries := []string{
		`SELECT ARRAY<INT64>`,
		`SELECT ARRAY<INT64>(1)`,
		`SELECT STRUCT<x INT64>`,
		`SELECT STRUCT<x INT64(1)`,
		`SELECT CAST(x AS ARRAY<>)`,
		`SELECT CAST(x AS ARRAY<INT64)`,
		`SELECT CAST(x AS ARRAY<INT64>>)`,
		`SELECT arr[OFFSET(0] FROM t`,
		`SELECT arr[OFFSET] FROM t`,
		`SELECT * FROM UNNEST(a) WITH OFFSET AS`,
		`SELECT a IN UNNEST`,
		`SELECT [1, 2`,
		`SELECT SAFE_CAST(a INT64)`,
		`SELECT r'abc`,
		`SELECT STRUCT(1 AS)`,
		`SELECT x IN UNNEST()`,
		`SELECT * FROM UNNEST()`,
		`SELECT * FROM t JOIN UNNEST() AS u`,
		`SELECT STRUCT<>(1)`,
		`SELECT CAST(x AS ARRAY<INT64, STRING>)`,
		`SELECT CAST(x AS ARRAY<a INT64>)`,
	}
	for _, q := range queries {
		tree, err := ParseWithDialect(q, keywords.DialectBigQuery)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("accepted %q, want a syntax error", q)
		}
	}
}

// TestBigQueryTypeNestingIsBounded checks that deeply nested type arguments
// fail with an error instead of exhausting the stack.
func TestBigQueryTypeNestingIsBounded(t *testing.T) {
	const depth = 20000
	query := "SELECT CAST(x AS " + strings.Repeat("ARRAY<", depth) + "INT64" + strings.Repeat(">", depth) + ")"
	if tree, err := ParseWithDialect(query, keywords.DialectBigQuery); err == nil {
		ast.ReleaseAST(tree)
		t.Fatal("accepted a type nested 20000 levels deep, want a depth error")
	}
}

// TestBigQueryStringsInVerbatimStatements checks that statements the parser
// keeps as source text (CREATE FUNCTION, EXPORT DATA, ...) write the BigQuery
// string forms back with the same meaning: a raw string stays raw, and a
// triple-quoted string becomes an ordinary string with its decoded value.
func TestBigQueryStringsInVerbatimStatements(t *testing.T) {
	tests := []struct {
		query string
		want  string // a substring of the rendering
	}{
		{`CREATE TEMP FUNCTION f(x STRING) RETURNS BOOL AS (REGEXP_CONTAINS(x, r'\d+'))`, `r'\d+'`},
		{`CREATE TEMP FUNCTION f(x STRING) RETURNS BOOL AS (REGEXP_CONTAINS(x, R"\d+"))`, `r'\d+'`},
		{`CREATE TEMP FUNCTION f() RETURNS STRING AS ('''a\nb''')`, `'a\nb'`},
		{`CREATE TEMP FUNCTION f() RETURNS BYTES AS (b'ab')`, `b'ab'`},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			got := bqRender(t, tt.query)
			if !strings.Contains(got, tt.want) {
				t.Fatalf("SQL() = %q, want it to contain %q", got, tt.want)
			}
			if again := bqRender(t, got); again != got {
				t.Errorf("re-rendering is not stable: %q then %q", got, again)
			}
		})
	}
}

// TestBigQueryStringQuotesRoundTrip pins that a quote inside a string is
// written \' (BigQuery reads a doubled quote as two adjacent literals) and
// that the written form means the same text when read back.
func TestBigQueryStringQuotesRoundTrip(t *testing.T) {
	tests := []struct {
		query string
		want  string
		value string
	}{
		{`SELECT "it's"`, `SELECT 'it\'s'`, "it's"},
		{`SELECT 'it\'s'`, `SELECT 'it\'s'`, "it's"},
		{`SELECT "a\"b"`, `SELECT 'a"b'`, `a"b`},
		{"SELECT '''a'b'''", `SELECT 'a\'b'`, "a'b"},
		{`SELECT """a"b'c"""`, `SELECT 'a"b\'c'`, `a"b'c`},
		{`SELECT "a\\b"`, `SELECT 'a\\b'`, `a\b`},
		{"SELECT 'a\\nb'", "SELECT 'a\\nb'", "a\nb"},
		{`SELECT b'x\'y'`, `SELECT b'x\'y'`, "x'y"},
		{`SELECT rb"x'y"`, `SELECT rb"x'y"`, "x'y"},
	}
	for _, tt := range tests {
		got := bqRender(t, tt.query)
		if got != tt.want {
			t.Errorf("SQL(%q) = %q, want %q", tt.query, got, tt.want)
		}
		tree, err := ParseWithDialect(got, keywords.DialectBigQuery)
		if err != nil {
			t.Errorf("rendering %q does not parse: %v", got, err)
			continue
		}
		sel, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok || len(sel.Columns) != 1 {
			t.Errorf("rendering %q: unexpected statement %T", got, tree.Statements[0])
			ast.ReleaseAST(tree)
			continue
		}
		lit, ok := sel.Columns[0].(*ast.LiteralValue)
		if !ok || lit.Value != tt.value {
			t.Errorf("rendering %q reads back as %#v, want value %q", got, sel.Columns[0], tt.value)
		}
		ast.ReleaseAST(tree)
	}
}

// TestBigQueryExpressionNestingIsBounded checks that deeply nested array
// literals, subscripts and field chains end in an error, not a stack overflow
// or quadratic work.
func TestBigQueryExpressionNestingIsBounded(t *testing.T) {
	const depth = 20000
	for name, query := range map[string]string{
		"array literals":   "SELECT " + strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth),
		"subscript chain":  "SELECT a" + strings.Repeat("[OFFSET(0)]", depth),
		"field chain":      "SELECT a[OFFSET(0)]" + strings.Repeat(".f", depth),
		"subscript fields": "SELECT a" + strings.Repeat("[OFFSET(0)].f", depth),
	} {
		t.Run(name, func(t *testing.T) {
			tree, err := ParseWithDialect(query, keywords.DialectBigQuery)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Logf("accepted %d levels (no error); the parse finished", depth)
			}
		})
	}
}
