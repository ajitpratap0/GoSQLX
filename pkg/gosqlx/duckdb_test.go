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

package gosqlx

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/dialectaudit"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// duckDBStatements reads testdata/<name>: one statement per line, checked
// against DuckDB itself when the file was written.
func duckDBStatements(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "# ") {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s holds no statement", name)
	}
	return out
}

// TestDuckDB_Valid parses, formats and re-parses every statement, and checks
// that both renderers give SQL that they give again.
func TestDuckDB_Valid(t *testing.T) {
	upper := DefaultFormatOptions()
	upper.UppercaseKeywords = true
	for _, sql := range duckDBStatements(t, "duckdb_valid.txt") {
		r := dialectaudit.Check(sql, keywords.DialectDuckDB, ParseWithDialect, func(tree *ast.AST) string { return FormatAST(tree) })
		if r.Stage != "ok" {
			t.Errorf("%s\n  fails at %s: %s", sql, r.Stage, r.Error)
			continue
		}
		first := duckDBRender(t, sql)
		if again := duckDBRender(t, first); again != first {
			t.Errorf("SQL() is not stable for %s\n  first:  %s\n  second: %s", sql, first, again)
		}
		out, err := FormatWithDialect(sql, upper, keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("format %s: %v", sql, err)
			continue
		}
		if again, err := FormatWithDialect(out, upper, keywords.DialectDuckDB); err != nil || again != out {
			t.Errorf("format is not stable for %s\n  first:  %s\n  second: %s\n  error:  %v", sql, out, again, err)
		}
	}
}

func TestDuckDB_Invalid(t *testing.T) {
	for _, sql := range duckDBStatements(t, "duckdb_invalid.txt") {
		if tree, err := ParseWithDialect(sql, keywords.DialectDuckDB); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("accepted: %s", sql)
		}
	}
}

func duckDBRender(t *testing.T, sql string) string {
	t.Helper()
	tree, err := ParseWithDialect(sql, keywords.DialectDuckDB)
	if err != nil {
		t.Errorf("parse %s: %v", sql, err)
		return ""
	}
	defer ast.ReleaseAST(tree)
	return tree.SQL()
}

// grouped writes e with every operator in parentheses, so that the text shows
// how the operands bind.
func grouped(e ast.Expression) string {
	switch x := e.(type) {
	case *ast.BinaryExpression:
		op := x.Operator
		if x.CustomOp != nil {
			op = x.CustomOp.String()
		}
		if x.Not {
			op = "NOT " + op
		}
		return "(" + grouped(x.Left) + " " + op + " " + grouped(x.Right) + ")"
	case *ast.UnaryExpression:
		if x.Operator == ast.PGPostfixFactorial {
			return "(" + grouped(x.Expr) + "!)"
		}
		return "(" + x.Operator.String() + " " + grouped(x.Expr) + ")"
	case interface{ SQL() string }:
		return x.SQL()
	}
	return "?"
}

// TestDuckDB_Precedence pins how operators bind. The expected groupings were
// compared with DuckDB's own parse tree.
func TestDuckDB_Precedence(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"a + b * c", "(a + (b * c))"},
		{"a // b * c", "((a // b) * c)"},
		{"a ** b ^ c", "((a ** b) ^ c)"},
		{"-a ** b", "((- a) ** b)"},
		{"a = b OR c AND NOT d", "((a = b) OR (c AND (NOT d)))"},
		{"a || b + c", "(a || (b + c))"},
		{"a || b < c", "((a || b) < c)"},
		{"a & b || c", "((a & b) || c)"},
		{"a -> b = c", "(a -> (b = c))"},
		{"a -> b -> c", "((a -> b) -> c)"},
		{"a <-> b < c", "((a <-> b) < c)"},
		{"a!  + b", "((a!) + b)"},
	} {
		tree, err := ParseWithDialect("SELECT "+tc.sql+" FROM t", keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("%s: got %T", tc.sql, tree.Statements[0])
		}
		if got := grouped(stmt.Columns[0]); got != tc.want {
			t.Errorf("%s binds as %s, want %s", tc.sql, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}

func TestDuckDB_Tables(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want []string
	}{
		{"FROM a SELECT x WHERE y > 1", []string{"a"}},
		{"SELECT * FROM a ASOF JOIN b USING (k)", []string{"a", "b"}},
		{"PIVOT a ON x USING sum(y)", []string{"a"}},
		{"WITH c AS (FROM a) PIVOT c JOIN b USING (k) ON x USING sum(y)", []string{"a", "b"}},
		{"UNPIVOT (FROM a JOIN b USING (k)) ON x INTO NAME n VALUE v", []string{"a", "b"}},
		{"WITH c AS (FROM a) FROM c JOIN b USING (k)", []string{"a", "b"}},
		{"SELECT * FROM (FROM a) UNION BY NAME FROM b", []string{"a", "b"}},
	} {
		tree, err := ParseWithDialect(tc.sql, keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		got := ExtractTables(tree)
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: tables %v, want %v", tc.sql, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}

func TestDuckDB_BoundNamesAreNotColumns(t *testing.T) {
	for _, sql := range []string{
		"SELECT [x + y FOR x IN l IF x > 1] FROM t",
		"SELECT list_transform(l, lambda x: x + y) FROM t",
		"SELECT list_transform(l, x -> x + y) FROM t",
		"SELECT {id: l, \"name\": y} FROM t",
		"SELECT MAP {l: y} FROM t",
	} {
		tree, err := ParseWithDialect(sql, keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		got := ExtractColumns(tree)
		slices.Sort(got)
		if !slices.Equal(got, []string{"l", "y"}) {
			t.Errorf("%s: columns %v, want [l y]", sql, got)
		}
		ast.ReleaseAST(tree)
	}
}

// TestDuckDB_OtherDialects checks that DuckDB's grammar stays out of the
// others.
func TestDuckDB_OtherDialects(t *testing.T) {
	for _, sql := range []string{
		"PIVOT a ON x USING sum(y)",
		"SELECT * FROM a x POSITIONAL JOIN b",
		"SELECT x: 1",
		"SELECT f(x + 1 FOR x IN l)",
		"SELECT * EXCLUDE (a) FROM t",
	} {
		for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer} {
			if tree, err := ParseWithDialect(sql, d); err == nil {
				ast.ReleaseAST(tree)
				t.Errorf("%s accepts %s", d, sql)
			}
		}
	}
}

func TestDuckDB_TranspileRefused(t *testing.T) {
	for _, pair := range [][2]keywords.SQLDialect{
		{keywords.DialectDuckDB, keywords.DialectPostgreSQL},
		{keywords.DialectMySQL, keywords.DialectDuckDB},
		{keywords.DialectGeneric, keywords.DialectDuckDB},
	} {
		out, err := Transpile("SELECT 1", pair[0], pair[1])
		if _, ok := errors.AsType[*transpiler.UnsupportedConstructError](err); !ok || out != "" {
			t.Errorf("%s to %s: got %q, %v", pair[0], pair[1], out, err)
		}
	}
	if out, err := Transpile("from t", keywords.DialectDuckDB, keywords.DialectDuckDB); err != nil || out == "" {
		t.Errorf("duckdb to duckdb: got %q, %v", out, err)
	}
}

// TestDuckDB_KeptSpelling checks source text that both renderers must keep:
// an ASC, which differs from no direction when default_order is DESC, and the
// bare names of functions that are keywords elsewhere. The comma of the tuple
// (1,) tells it from the value (1).
func TestDuckDB_KeptSpelling(t *testing.T) {
	for _, sql := range []string{
		"SELECT a FROM s ORDER BY a ASC, b, c DESC",
		"SELECT sum(a) OVER (PARTITION BY b ORDER BY c ASC NULLS LAST) FROM s",
		"SELECT list(a ORDER BY b ASC), filter(a, x -> x) FROM s",
		`SELECT "list"(a) FROM s`,
		"SELECT (1,), (1), (1, 2) FROM s WHERE (a, b) IN ((1,), (3, 4))",
	} {
		if got := duckDBRender(t, sql); got != sql {
			t.Errorf("SQL()\n  got:  %s\n  want: %s", got, sql)
		}
		out, err := FormatWithDialect(sql, DefaultFormatOptions(), keywords.DialectDuckDB)
		if got := strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";"); err != nil || got != sql {
			t.Errorf("format\n  got:  %s\n  want: %s\n  error: %v", got, sql, err)
		}
	}
	tree, err := ParseWithDialect("SELECT a FROM s ORDER BY a ASC", keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatAST(tree); strings.Contains(got, "ASC") {
		t.Errorf("PostgreSQL output changed: %s", got)
	}
}
