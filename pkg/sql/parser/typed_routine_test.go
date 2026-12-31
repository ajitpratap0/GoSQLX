// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// parseRoutine parses sql, which must be one routine definition.
func parseRoutine(t *testing.T, sql string) *ast.CreateRoutineStatement {
	t.Helper()
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	if len(tree.Statements) != 1 {
		t.Fatalf("%q: %d statements, want 1", sql, len(tree.Statements))
	}
	r, ok := tree.Statements[0].(*ast.CreateRoutineStatement)
	if !ok {
		t.Fatalf("%q: got %T, want *ast.CreateRoutineStatement", sql, tree.Statements[0])
	}
	return r
}

func TestTSQLRoutineShapes(t *testing.T) {
	tests := []struct {
		sql  string
		kind string
		body string // the types of the body statements
		out  string // SQL(), when it differs from sql
	}{
		{"CREATE PROC p AS SELECT 1", "CREATE PROC", "[Select]", ""},
		{"CREATE OR ALTER PROCEDURE dbo.p AS SELECT 1; UPDATE t SET a = 1", "CREATE PROCEDURE", "[Select Update]", ""},
		{"ALTER PROC p AS BEGIN TRY SELECT 1; END TRY BEGIN CATCH THROW; END CATCH; RETURN 0", "ALTER PROC", "[TryCatch Return]", ""},
		{"ALTER PROCEDURE p AS BEGIN SET NOCOUNT ON; END", "ALTER PROCEDURE", "[Block]", ""},
		{"CREATE PROC p AS SELECT 1 SELECT 2 IF @x = 1 BREAK ELSE CONTINUE", "CREATE PROC", "[Select Select If]", ""},
		{"CREATE PROC p AS ;WITH c AS (SELECT 1 AS a) SELECT a FROM c; SELECT 2;", "CREATE PROC", "[Select Select]",
			"CREATE PROC p AS WITH c AS (SELECT 1 AS a) SELECT a FROM c; SELECT 2"},
		{"CREATE PROC p WITH RECOMPILE, EXECUTE AS OWNER FOR REPLICATION AS SELECT 1", "CREATE PROC", "[Select]", ""},
		{"CREATE FUNCTION f() RETURNS INT BEGIN RETURN 1 END", "CREATE FUNCTION", "[Block]", ""},
		{"ALTER FUNCTION f(@x INT) RETURNS TABLE WITH SCHEMABINDING AS RETURN (SELECT a FROM dbo.t)", "ALTER FUNCTION", "[Return]", ""},
		{"CREATE FUNCTION f() RETURNS TABLE AS RETURN (WITH c AS (SELECT 1 AS a) SELECT a FROM c)", "CREATE FUNCTION", "[Return]", ""},
		{"CREATE FUNCTION f() RETURNS TABLE AS RETURN SELECT a FROM t UNION ALL SELECT 2", "CREATE FUNCTION", "[Return]", ""},
		{"CREATE FUNCTION f() RETURNS TABLE RETURN WITH c AS (SELECT 1 AS a) SELECT a FROM c", "CREATE FUNCTION", "[Return]", ""},
		{"CREATE FUNCTION f() RETURNS @t TABLE (a INT, b INT) AS BEGIN INSERT INTO @t SELECT 1, 2; RETURN END", "CREATE FUNCTION", "[Block]", ""},
		{"CREATE PROC p AS EXTERNAL NAME a.[b.c].d", "CREATE PROC", "[]", ""},
		// What the parser cannot read stays verbatim inside the body.
		{"CREATE PROC p AS SELEC 1 garbage", "CREATE PROC", "[Utility(SELEC)]", ""},
		{"CREATE PROC p AS SELECT 1; GOTO l; l:", "CREATE PROC", "[Select Utility(GOTO) Label]", ""},
	}
	for _, tc := range tests {
		t.Run(tc.sql, func(t *testing.T) {
			r := parseRoutine(t, tc.sql)
			if got := ast.StatementKind(r); got != tc.kind {
				t.Errorf("kind = %q, want %q", got, tc.kind)
			}
			if got := fmt.Sprint(stmtShapes(&ast.AST{Statements: r.Body})); got != tc.body {
				t.Errorf("body = %s, want %s", got, tc.body)
			}
			want := tc.out
			if want == "" {
				want = tc.sql
			}
			if got := r.SQL(); got != want {
				t.Errorf("SQL() = %q\nwant    %q", got, want)
			}
			if again := parseRoutine(t, want).SQL(); again != want {
				t.Errorf("second SQL() = %q", again)
			}
			if r.Text != strings.TrimSuffix(tc.sql, ";") {
				t.Errorf("Text = %q", r.Text)
			}
			if r.Pos != (models.Location{Line: 1, Column: 1}) || r.End.Column != len(r.Text)+1 {
				t.Errorf("span = %v - %v", r.Pos, r.End)
			}
		})
	}
}

func TestTSQLRoutineParams(t *testing.T) {
	const list = "@a INT = 1, @b AS VARCHAR(10) = N'x' OUTPUT, @c CURSOR VARYING OUTPUT, @d [dbo].[my type] READONLY, " +
		"@e DECIMAL(10, 2) OUT, @f xml(CONTENT dbo.sc), @g INT NOT NULL = -1, @h sysname NULL = NULL"
	want := []ast.RoutineParam{
		{Name: "@a", DataType: "INT"},
		{Name: "@b", DataType: "AS VARCHAR(10)", Output: true},
		{Name: "@c", DataType: "CURSOR", Varying: true, Output: true},
		{Name: "@d", DataType: "[dbo].[my type]", ReadOnly: true},
		{Name: "@e", DataType: "DECIMAL(10, 2)", Output: true, Out: true},
		{Name: "@f", DataType: "xml(CONTENT dbo.sc)"},
		{Name: "@g", DataType: "INT", NotNull: true},
		{Name: "@h", DataType: "sysname", Null: true},
	}
	for _, sql := range []string{
		"CREATE PROC p " + list + " AS SELECT 1",
		"CREATE PROC p (" + list + ") AS SELECT 1",
		"CREATE FUNCTION f(" + list + ") RETURNS INT AS BEGIN RETURN 1; END",
	} {
		r := parseRoutine(t, sql)
		if r.ParamsParens != strings.Contains(sql, "(@a") {
			t.Errorf("ParamsParens = %v: %s", r.ParamsParens, sql)
		}
		if len(r.Params) != len(want) {
			t.Fatalf("%d parameters, want %d: %s", len(r.Params), len(want), sql)
		}
		for i, p := range r.Params {
			got := *p
			if hasDefault := strings.Contains("@a @b @g @h", got.Name); (got.Default != nil) != hasDefault {
				t.Errorf("%s: default %v", got.Name, got.Default)
			}
			got.Default, got.Pos = nil, models.Location{}
			if !reflect.DeepEqual(got, want[i]) {
				t.Errorf("parameter %d = %+v, want %+v", i, got, want[i])
			}
		}
		if r.SQL() != sql {
			t.Errorf("SQL() = %q\nwant    %q", r.SQL(), sql)
		}
	}
}

func TestTSQLRoutineReturnQuery(t *testing.T) {
	r := parseRoutine(t, "CREATE FUNCTION f() RETURNS TABLE AS RETURN SELECT a FROM t")
	ret, ok := r.Body[0].(*ast.ReturnStatement)
	if !ok || ret.Query == nil || ret.Value != nil || ret.Text != "RETURN SELECT a FROM t" {
		t.Fatalf("body = %#v", r.Body[0])
	}
	seen := false
	ast.Inspect(r, func(n ast.Node) bool {
		if tr, ok := n.(*ast.TableReference); ok && tr.Name == "t" {
			seen = true
		}
		return true
	})
	if !seen {
		t.Error("the walk does not reach the table of the query")
	}
}

// Definitions the typed node cannot hold keep their verbatim form.
func TestTSQLRoutineStaysVerbatim(t *testing.T) {
	for _, sql := range []string{
		"CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END $$",
		"CREATE PROC p; ",
	} {
		tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
		if _, ok := tree.Statements[0].(*ast.UtilityStatement); !ok {
			t.Errorf("%q: got %T", sql, tree.Statements[0])
		}
		ast.ReleaseAST(tree)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectPostgreSQL} {
		if _, err := ParseWithDialect("ALTER PROC p AS SELECT 1", d); err == nil {
			t.Errorf("%s accepts ALTER PROC", d)
		}
	}
}

// A procedure or trigger body without BEGIN ... END runs to the end of the
// batch; one that is a block ends with the block.
func TestTSQLRoutineBodyEnd(t *testing.T) {
	d := keywords.DialectSQLServer
	runShapeCases(t, []shapeCase{
		{"open body", d, "CREATE PROC p AS SELECT 1; SELECT 2;; SELECT 3;", "[CreateRoutine]"},
		{"open body to go", d, "CREATE PROC p AS SELECT 1; SELECT 2;\nGO\nSELECT 3; SELECT 4", "[CreateRoutine BatchSeparator Select Select]"},
		{"begin try", d, "ALTER PROC p AS BEGIN TRY SELECT 1; END TRY BEGIN CATCH END CATCH; SELECT 2", "[CreateRoutine]"},
		{"begin tran", d, "CREATE PROC p AS BEGIN TRAN; COMMIT; SELECT 2", "[CreateRoutine]"},
		{"block body", d, "CREATE PROC p AS BEGIN SELECT 1; END; SELECT 2", "[CreateRoutine Select]"},
		{"parameter with as", d, "CREATE PROC p @a AS INT, @b INT AS SELECT 1; SELECT 2", "[CreateRoutine]"},
		{"execute as", d, "CREATE PROC p WITH EXECUTE AS OWNER AS BEGIN SELECT 1; END; SELECT 2", "[CreateRoutine Select]"},
		{"external", d, "CREATE PROC p AS EXTERNAL NAME a.b.c; SELECT 2", "[CreateRoutine Select]"},
		{"inline function", d, "CREATE FUNCTION f() RETURNS TABLE AS RETURN SELECT 1 AS a; SELECT 2", "[CreateRoutine Select]"},
		{"trigger", d, "CREATE TRIGGER g ON t AFTER INSERT AS UPDATE t SET a = 1; SELECT 2", "[CreateTrigger]"},
		{"block trigger", d, "CREATE TRIGGER g ON t AFTER INSERT AS BEGIN SELECT 1; END; SELECT 2", "[CreateTrigger Select]"},
	})
}

// The legacy fingerprint's parse keeps the shapes and boundaries its stored
// values were made with.
func TestTSQLRoutineLegacyParse(t *testing.T) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	tokens, err := tkz.Tokenize([]byte("CREATE PROC p AS SELECT 1; BREAK"))
	if err != nil {
		t.Fatal(err)
	}
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)), WithLegacyExpressionShapes(), WithStableNameMarks())
	defer p.Release()
	tree, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if got := fmt.Sprint(stmtShapes(tree)); got != "[Utility(CREATE PROC) Utility(BREAK)]" {
		t.Errorf("statements = %s", got)
	}
}

func TestTSQLRoutineDepthLimit(t *testing.T) {
	for _, depth := range []int{50, 99, 100, 101, 400} {
		sql := "CREATE PROC p AS " + strings.Repeat("BEGIN ", depth) + "SELECT 1 " + strings.Repeat("END ", depth)
		r := parseRoutine(t, strings.TrimSpace(sql))
		if opaque := (&ast.AST{Statements: []ast.Statement{r}}).HasOpaqueTSQL(); opaque != (depth > 100) && depth != 99 && depth != 100 {
			t.Errorf("depth %d: opaque = %v", depth, opaque)
		}
	}
}

// Parse time grows linearly with the body and with the ';' between its
// statements.
func TestTSQLRoutineScale(t *testing.T) {
	script := func(name, unit string, n int) string {
		if name == "as" {
			return "CREATE PROC p WITH " + strings.Repeat(unit, n) + "OWNER AS SELECT 1"
		}
		return "CREATE PROC p AS SELECT 1; " + strings.Repeat(unit, n) + "SELECT 2"
	}
	for name, unit := range map[string]string{"statements": "SELECT 1; ", "semicolons": ";", "as": "EXECUTE AS "} {
		t.Run(name, func(t *testing.T) {
			parse := func(sql string) func() {
				return func() {
					tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
					if err != nil {
						t.Fatal(err)
					}
					ast.ReleaseAST(tree)
				}
			}
			scaletest.AssertLinearGrowth(t, name, 10, parse(script(name, unit, 1500)), parse(script(name, unit, 6000)))
		})
	}
}

// A ';' right after AS makes the body run to the end of the batch even when it
// starts with a BEGIN ... END block, so writing it back must keep that ';'.
func TestTSQLRoutineSemicolonAfterAs(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"CREATE PROCEDURE p AS; BEGIN SELECT 1 END; SELECT 2", "AS; BEGIN"},
		{"CREATE PROCEDURE p AS; BEGIN SELECT 1 END SELECT 2; SELECT 3", "AS; BEGIN"},
		{"CREATE TRIGGER g ON t AFTER INSERT AS; BEGIN SELECT 1 END; SELECT 2", "AS; BEGIN"},
		{"CREATE PROCEDURE p AS; BEGIN SELECT 1 END", "AS BEGIN"},
		{"CREATE PROCEDURE p AS; SELECT 1; SELECT 2", "AS SELECT"},
		{"CREATE PROCEDURE p AS BEGIN SELECT 1 END SELECT 2", "AS BEGIN"},
	} {
		sql := tc.sql
		for range 2 { // the second round parses what the first wrote
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse %q: %v", sql, err)
			}
			if len(tree.Statements) != 1 {
				t.Fatalf("%q: %d statements, want 1", sql, len(tree.Statements))
			}
			sql = tree.SQL()
			ast.ReleaseAST(tree)
			if !strings.Contains(sql, tc.want) {
				t.Errorf("%q was written as %q, want %q in it", tc.sql, sql, tc.want)
			}
		}
	}
}
