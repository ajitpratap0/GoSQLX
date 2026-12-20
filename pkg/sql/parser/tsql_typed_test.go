// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func parseS2(t *testing.T, sql string) *ast.AST {
	t.Helper()
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	return tree
}

func requireS2Block(t *testing.T, stmt ast.Statement) *ast.BlockStatement {
	t.Helper()
	block, ok := stmt.(*ast.BlockStatement)
	if !ok {
		t.Fatalf("got %T, want *ast.BlockStatement", stmt)
	}
	return block
}

func TestTSQLTypedS2MixedBlock(t *testing.T) {
	tree := parseS2(t, "BEGIN SELECT 1; INSERT INTO t (a) VALUES (2); BEGIN SELECT 3; END; IF @x = 1 PRINT 4; END")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements", len(tree.Statements))
	}
	body := requireS2Block(t, tree.Statements[0]).Body
	if len(body) != 4 {
		t.Fatalf("got %d children, want 4", len(body))
	}
	if _, ok := body[0].(*ast.SelectStatement); !ok {
		t.Errorf("SELECT got %T", body[0])
	}
	if _, ok := body[1].(*ast.InsertStatement); !ok {
		t.Errorf("INSERT got %T", body[1])
	}
	nested := requireS2Block(t, body[2])
	if len(nested.Body) != 1 {
		t.Fatalf("nested block children: %d", len(nested.Body))
	}
	if _, ok := nested.Body[0].(*ast.SelectStatement); !ok {
		t.Errorf("nested SELECT got %T", nested.Body[0])
	}
	conditional, ok := body[3].(*ast.IfStatement)
	if !ok || len(conditional.Branches) != 1 {
		t.Fatalf("IF got %T (%v)", body[3], body[3])
	}
	if !tree.HasOpaqueTSQL() {
		t.Error("opaque PRINT inside typed IF was not reported")
	}
}

func TestTSQLTypedS2EmptyAndLabel(t *testing.T) {
	for _, sql := range []string{"BEGIN END"} {
		t.Run(sql, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements", len(tree.Statements))
			}
			if body := requireS2Block(t, tree.Statements[0]).Body; len(body) != 0 {
				t.Fatalf("empty block has %d children", len(body))
			}
			if tree.HasOpaqueTSQL() {
				t.Error("empty block marked opaque")
			}
		})
	}
	tree := parseS2(t, "done: BEGIN SELECT 1; END")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 2 {
		t.Fatalf("got %d statements, want label and block", len(tree.Statements))
	}
	label, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok || label.Kind != "LABEL" {
		t.Fatalf("phase-1 label got %T", tree.Statements[0])
	}
	requireS2Block(t, tree.Statements[1])
}

func TestTSQLTypedS2TryCatch(t *testing.T) {
	tree := parseS2(t, "BEGIN TRY SELECT 1; BEGIN SELECT 2; END; END TRY BEGIN CATCH INSERT INTO t (a) VALUES (3); END CATCH")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements", len(tree.Statements))
	}
	stmt, ok := tree.Statements[0].(*ast.TryCatchStatement)
	if !ok {
		t.Fatalf("got %T, want *ast.TryCatchStatement", tree.Statements[0])
	}
	if len(stmt.Try) != 2 || len(stmt.Catch) != 1 {
		t.Fatalf("try/catch lengths = %d/%d", len(stmt.Try), len(stmt.Catch))
	}
	if _, ok := stmt.Try[0].(*ast.SelectStatement); !ok {
		t.Errorf("try SELECT got %T", stmt.Try[0])
	}
	requireS2Block(t, stmt.Try[1])
	if _, ok := stmt.Catch[0].(*ast.InsertStatement); !ok {
		t.Errorf("catch INSERT got %T", stmt.Catch[0])
	}
	if tree.HasOpaqueTSQL() {
		t.Error("fully typed try/catch marked opaque")
	}
}

func TestTSQLTypedS2SoftChildFallback(t *testing.T) {
	for _, sql := range []string{
		"BEGIN SELECT 1; SELECT FROM; SELECT 2; END",
		"BEGIN TRY SELECT 1; SELECT FROM; SELECT 2; END TRY BEGIN CATCH SELECT 3; END CATCH",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements", len(tree.Statements))
			}
			var body []ast.Statement
			if block, ok := tree.Statements[0].(*ast.BlockStatement); ok {
				body = block.Body
			} else if tc, ok := tree.Statements[0].(*ast.TryCatchStatement); ok {
				body = tc.Try
			} else {
				t.Fatalf("container got %T", tree.Statements[0])
			}
			if len(body) != 3 {
				t.Fatalf("got %d children, want 3", len(body))
			}
			for _, i := range []int{0, 2} {
				if _, ok := body[i].(*ast.SelectStatement); !ok {
					t.Errorf("sibling %d got %T", i, body[i])
				}
			}
			if _, ok := body[1].(*ast.UtilityStatement); !ok {
				t.Errorf("bad SELECT got %T", body[1])
			}
			if !tree.HasOpaqueTSQL() {
				t.Error("soft child fallback not reported")
			}
		})
	}
}

func TestTSQLTypedS2MalformedContainer(t *testing.T) {
	tree := parseS2(t, "BEGIN TRY SELECT 1 END TRY")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements", len(tree.Statements))
	}
	stmt, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok || stmt.Kind != "BEGIN" {
		t.Fatalf("tier-2 fallback got %T", tree.Statements[0])
	}
	if stmt.SQL() != "BEGIN TRY SELECT 1 END TRY" {
		t.Errorf("fallback SQL = %q", stmt.SQL())
	}
	if tree.HasOpaqueTSQL() {
		t.Error("top-level legacy fallback marked opaque")
	}
	for _, sql := range []string{"BEGIN SELECT 1", "BEGIN TRY SELECT 1"} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			defer ast.ReleaseAST(tree)
			if err == nil {
				t.Fatal("missing END accepted")
			}
			if !strings.Contains(err.Error(), "E2002") || !strings.Contains(err.Error(), "expected END") || !strings.Contains(err.Error(), "got EOF") {
				t.Fatalf("missing END error = %v", err)
			}
		})
	}
}

// A block nested in another and left open at the end of input, whose END is
// read past the last token, falls back to the verbatim form instead of
// indexing past the tokens (found by FuzzFormatSourceCase).
func TestTSQLTypedS2NestedBlockOpenAtEOF(t *testing.T) {
	for _, sql := range []string{"BEGIN 0 BEGIN !BEGIN", "begin 0 begin !begin"} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements, want 1", len(tree.Statements))
			}
			u, ok := tree.Statements[0].(*ast.UtilityStatement)
			if !ok {
				t.Fatalf("got %T, want the verbatim *ast.UtilityStatement", tree.Statements[0])
			}
			if u.Kind != "BEGIN" || u.Text != sql {
				t.Errorf("verbatim form: kind %q text %q, want BEGIN and the input as written", u.Kind, u.Text)
			}
		})
	}
}

// Blocks nested past the parser's depth limit, which parsed before blocks
// were typed, still parse: the blocks within the limit are typed and the
// innermost one that reaches the limit is kept verbatim.
func TestTSQLTypedS2DepthLimit(t *testing.T) {
	for _, depth := range []int{99, 100, 101, 150, 1000} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			sql := strings.Repeat("BEGIN ", depth) + "SELECT 1 " + strings.Repeat("END ", depth)
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			statements, typed := tree.Statements, 0
			for {
				if len(statements) != 1 {
					t.Fatalf("level %d: %d statements", typed, len(statements))
				}
				block, ok := statements[0].(*ast.BlockStatement)
				if !ok {
					break
				}
				typed++
				statements = block.Body
			}
			if typed == depth {
				if _, ok := statements[0].(*ast.SelectStatement); !ok {
					t.Fatalf("innermost statement is %T", statements[0])
				}
				return
			}
			leaf, ok := statements[0].(*ast.UtilityStatement)
			if !ok || leaf.Kind != "BEGIN" {
				t.Fatalf("level %d: got %T, want the verbatim block", typed, statements[0])
			}
			if typed == 0 || !tree.HasOpaqueTSQL() {
				t.Fatalf("typed levels %d, HasOpaqueTSQL %v", typed, tree.HasOpaqueTSQL())
			}
		})
	}
}

// A statement too deeply nested inside a block makes that block verbatim
// instead of failing the script, as it parsed before blocks were typed.
func TestTSQLTypedS2DeepStatementInsideBlock(t *testing.T) {
	deep := "SELECT " + strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300)
	tree, err := ParseWithDialect("BEGIN SELECT 1; BEGIN "+deep+" END END", keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	outer, ok := tree.Statements[0].(*ast.BlockStatement)
	if !ok || len(outer.Body) != 2 {
		t.Fatalf("outer: %T with %d statements", tree.Statements[0], len(outer.Body))
	}
	if _, ok := outer.Body[0].(*ast.SelectStatement); !ok {
		t.Fatalf("first statement is %T", outer.Body[0])
	}
	if leaf, ok := outer.Body[1].(*ast.UtilityStatement); !ok || leaf.Kind != "BEGIN" {
		t.Fatalf("inner block is %T, want the verbatim block", outer.Body[1])
	}
	// At top level the same statement is still rejected, as before.
	if _, err := ParseWithDialect(deep, keywords.DialectSQLServer); err == nil {
		t.Fatal("deep top-level statement parsed, want E2007")
	}
}

// s2StatementShape captures every statement recursively, including statements
// inside SQL nodes, so reparsing must preserve container and leaf node types.
func s2StatementShape(node ast.Node) string {
	var b strings.Builder
	var visit func(ast.Node)
	visit = func(n ast.Node) {
		if _, ok := n.(ast.Statement); ok {
			fmt.Fprintf(&b, "%T(", n)
		}
		for _, child := range n.Children() {
			visit(child)
		}
		if _, ok := n.(ast.Statement); ok {
			b.WriteByte(')')
		}
	}
	visit(node)
	return b.String()
}

func s2SQL(tree *ast.AST) string { return tree.SQL() }

func TestTSQLTypedS2Roundtrip(t *testing.T) {
	for _, sql := range []string{
		"BEGIN END", "done: BEGIN SELECT 1; END",
		"BEGIN SELECT 1; INSERT INTO t (a) VALUES (2); BEGIN SELECT 3; END; IF @x = 1 PRINT 4; END",
		"BEGIN TRY BEGIN SELECT 1; END; END TRY BEGIN CATCH SELECT 2; END CATCH",
		"BEGIN SELECT 1; SELECT FROM; SELECT 2; END",
	} {
		t.Run(sql, func(t *testing.T) {
			first := parseS2(t, sql)
			defer ast.ReleaseAST(first)
			canonical := s2SQL(first)
			second := parseS2(t, canonical)
			defer ast.ReleaseAST(second)
			if got, want := s2StatementShape(second), s2StatementShape(first); got != want {
				t.Errorf("statement types changed:\n%s\n%s", want, got)
			}
			if got := s2SQL(second); got != canonical {
				t.Errorf("SQL is not a fixpoint:\n%q\n%q", canonical, got)
			}
			if first.HasOpaqueTSQL() != second.HasOpaqueTSQL() {
				t.Error("opaque status changed")
			}
		})
	}
}

func TestTSQLTypedS2ConcurrentRelease(t *testing.T) {
	const sql = "BEGIN TRY BEGIN SELECT 1; END; END TRY BEGIN CATCH SELECT 2; END CATCH"
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iteration := 0; iteration < 50; iteration++ {
				func() {
					tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
					if err != nil {
						t.Error(err)
						return
					}
					defer ast.ReleaseAST(tree)
					if len(tree.Statements) != 1 {
						t.Errorf("got %d statements", len(tree.Statements))
						return
					}
					if _, ok := tree.Statements[0].(*ast.TryCatchStatement); !ok {
						t.Errorf("got %T", tree.Statements[0])
						return
					}
					if tree.HasOpaqueTSQL() {
						t.Error("unexpected opaque descendant")
					}
					_ = s2SQL(tree)
				}()
			}
		}()
	}
	wg.Wait()
}

// IF/WHILE preserve acceptance and retain the innermost opaque block fallback.
func TestTSQLTypedS2DepthLimitInsideOpaqueConditional(t *testing.T) {
	for _, prefix := range []string{"IF @x = 1 ", "WHILE @x = 1 "} {
		t.Run(prefix, func(t *testing.T) {
			sql := prefix + strings.Repeat("BEGIN ", 101) + strings.Repeat("END ", 101)
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			defer ast.ReleaseAST(tree)
			if err != nil {
				t.Fatalf("S2 must preserve the conditional's opaque fallback: %v", err)
			}
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements", len(tree.Statements))
			}
			if ast.StatementKind(tree.Statements[0]) != strings.Fields(prefix)[0] || !tree.HasOpaqueTSQL() {
				t.Fatalf("conditional lost its deep opaque fallback: %T", tree.Statements[0])
			}
		})
	}
}

func TestTSQLTypedS2NestedTryCatch(t *testing.T) {
	tree := parseS2(t, "BEGIN TRY BEGIN TRY SELECT 1; END TRY BEGIN CATCH SELECT 2; END CATCH; END TRY BEGIN CATCH BEGIN SELECT 3; END; END CATCH")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements", len(tree.Statements))
	}
	outer, ok := tree.Statements[0].(*ast.TryCatchStatement)
	if !ok {
		t.Fatalf("outer got %T", tree.Statements[0])
	}
	if len(outer.Try) != 1 || len(outer.Catch) != 1 {
		t.Fatalf("outer try/catch lengths %d/%d", len(outer.Try), len(outer.Catch))
	}
	inner, ok := outer.Try[0].(*ast.TryCatchStatement)
	if !ok {
		t.Fatalf("inner got %T", outer.Try[0])
	}
	if len(inner.Try) != 1 || len(inner.Catch) != 1 {
		t.Fatalf("inner try/catch lengths %d/%d", len(inner.Try), len(inner.Catch))
	}
	requireS2Block(t, outer.Catch[0])
	if tree.HasOpaqueTSQL() {
		t.Error("fully typed nested try/catch marked opaque")
	}
}

func TestTSQLTypedS2CorpusRoundtrip(t *testing.T) {
	typedFiles := 0
	for _, path := range tsqlBoundaryFiles(t) {
		input, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			first, err := ParseWithDialect(string(input), keywords.DialectSQLServer)
			defer ast.ReleaseAST(first)
			if err != nil {
				return
			}
			hasTyped := false
			var visit func(ast.Node)
			visit = func(n ast.Node) {
				switch n.(type) {
				case *ast.BlockStatement, *ast.TryCatchStatement, *ast.IfStatement, *ast.WhileStatement:
					hasTyped = true
				}
				for _, child := range n.Children() {
					visit(child)
				}
			}
			visit(first)
			if !hasTyped {
				return
			}
			typedFiles++
			t.Run(path, func(t *testing.T) {
				canonical := first.SQL()
				second := parseS2(t, canonical)
				defer ast.ReleaseAST(second)
				if got, want := s2StatementShape(second), s2StatementShape(first); got != want {
					t.Errorf("recursive statement types changed:\n%s\n%s", want, got)
				}
				if got := second.SQL(); got != canonical {
					t.Errorf("SQL is not a fixpoint:\n%q\n%q", canonical, got)
				}
				if first.HasOpaqueTSQL() != second.HasOpaqueTSQL() {
					t.Error("opaque status changed")
				}
			})
		}()
	}
	if typedFiles == 0 {
		t.Fatal("corpus contained no typed containers")
	}
}

func TestTSQLTypedS2Compatibility(t *testing.T) {
	cases := []struct {
		dialect         keywords.SQLDialect
		sql             string
		types, rendered []string
		errorText       string
	}{
		{keywords.DialectSQLServer, "BEGIN TRANSACTION; COMMIT", []string{"*ast.TransactionStatement", "*ast.TransactionStatement"}, []string{"BEGIN TRANSACTION", "COMMIT"}, ""},
		{keywords.DialectSQLServer, "BEGIN TRAN; ROLLBACK", []string{"*ast.TransactionStatement", "*ast.TransactionStatement"}, []string{"BEGIN TRAN", "ROLLBACK"}, ""},
		{keywords.DialectOracle, "BEGIN SELECT 1; END", []string{"*ast.UtilityStatement"}, []string{"BEGIN SELECT 1; END"}, ""},
		{keywords.DialectOracle, "BEGIN; SELECT 1; COMMIT;", []string{"*ast.UtilityStatement", "*ast.SelectStatement", "*ast.TransactionStatement"}, []string{"BEGIN", "SELECT 1", "COMMIT"}, ""},
		{keywords.DialectPostgreSQL, "BEGIN; SELECT 1; COMMIT;", []string{"*ast.TransactionStatement", "*ast.SelectStatement", "*ast.TransactionStatement"}, []string{"BEGIN", "SELECT 1", "COMMIT"}, ""},
		{keywords.DialectMySQL, "BEGIN; SELECT 1; COMMIT;", []string{"*ast.TransactionStatement", "*ast.SelectStatement", "*ast.TransactionStatement"}, []string{"BEGIN", "SELECT 1", "COMMIT"}, ""},
		{keywords.DialectPostgreSQL, "BEGIN SELECT 1; END", nil, nil, "Error E2002 at line 1, column 7: expected end of statement, got SELECT"},
		{keywords.DialectMySQL, "BEGIN SELECT 1; END", nil, nil, "Error E2002 at line 1, column 7: expected end of statement, got SELECT"},
	}
	for _, tc := range cases {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, tc.dialect)
			defer ast.ReleaseAST(tree)
			if tc.errorText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errorText) {
					t.Fatalf("want baseline error %q, got %v", tc.errorText, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(tree.Statements) != len(tc.types) {
				t.Fatalf("got %d statements, want %d", len(tree.Statements), len(tc.types))
			}
			for i, stmt := range tree.Statements {
				if got := fmt.Sprintf("%T", stmt); got != tc.types[i] {
					t.Errorf("statement %d type %s, want %s", i, got, tc.types[i])
				}
				renderer, ok := stmt.(interface{ SQL() string })
				if !ok {
					t.Fatalf("statement %d has no renderer", i)
				}
				if got := renderer.SQL(); got != tc.rendered[i] {
					t.Errorf("statement %d SQL %q, want %q", i, got, tc.rendered[i])
				}
			}
		})
	}
}

// A label read inside a typed block is a *ast.LabelStatement and renders as
// "name:" with no terminator.
func TestTSQLTypedBlockLabel(t *testing.T) {
	tests := []struct{ in, want string }{
		{"BEGIN lbl: SELECT 1; GOTO lbl; END", "BEGIN lbl: SELECT 1; GOTO lbl; END"},
		{"BEGIN TRY a: SELECT 1; END TRY BEGIN CATCH SELECT 2; END CATCH", "BEGIN TRY a: SELECT 1; END TRY BEGIN CATCH SELECT 2; END CATCH"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			tree := parseS2(t, tt.in)
			defer ast.ReleaseAST(tree)
			var body []ast.Statement
			switch s := tree.Statements[0].(type) {
			case *ast.BlockStatement:
				body = s.Body
			case *ast.TryCatchStatement:
				body = s.Try
			default:
				t.Fatalf("got %T", s)
			}
			if _, ok := body[0].(*ast.LabelStatement); !ok {
				t.Fatalf("label got %T, want *ast.LabelStatement", body[0])
			}
			if got := tree.Statements[0].(interface{ SQL() string }).SQL(); got != tt.want {
				t.Errorf("SQL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// "name :=" is not a T-SQL label: inside a block it stays the verbatim
// statement the parser produced before labels were typed.
func TestTSQLBlockAssignmentIsNotTypedLabel(t *testing.T) {
	for _, sql := range []string{"BEGIN v := v + 1; END", "BEGIN v:=1; END"} {
		tree := parseS2(t, sql)
		blk, ok := tree.Statements[0].(*ast.BlockStatement)
		if !ok || len(blk.Body) != 1 {
			t.Fatalf("%q: got %T", sql, tree.Statements[0])
		}
		util, ok := blk.Body[0].(*ast.UtilityStatement)
		if !ok || util.Kind != "V" {
			t.Errorf("%q: body is %T, want the verbatim utility statement", sql, blk.Body[0])
		}
		ast.ReleaseAST(tree)
	}
}

// An unbalanced block reports the position of the end of the input, as it did
// before nested blocks shared one boundary scan.
func TestTSQLUnbalancedBlockErrorPosition(t *testing.T) {
	sql := "BEGIN a(42); CASE WHEN 1 THEN b; ELSE c; END CASE; END"
	_, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	var se *sqlerrors.Error
	if !errors.As(err, &se) {
		t.Fatalf("want a structured error, got %v", err)
	}
	if se.Location.Line == 0 || se.Location.Column == 0 {
		t.Errorf("error location %+v, want the position of the end of input", se.Location)
	}
}

// A verbatim LABEL utility statement (older ASTs) renders without ';' too.
func TestTSQLBlockLegacyLabelRenders(t *testing.T) {
	blk := &ast.BlockStatement{Body: []ast.Statement{&ast.UtilityStatement{Kind: "LABEL", Text: "lbl:"}}}
	if got, want := blk.SQL(), "BEGIN lbl: END"; got != want {
		t.Errorf("SQL() = %q, want %q", got, want)
	}
}

// Statements inside blocks render like top-level statements, so a bare JOIN
// is written INNER JOIN (documented behaviour, see changelog.d).
func TestTSQLTypedBlockRendersInnerJoin(t *testing.T) {
	tree := parseS2(t, "BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END")
	defer ast.ReleaseAST(tree)
	got := tree.Statements[0].(interface{ SQL() string }).SQL()
	want := "BEGIN SELECT a FROM t1 INNER JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END"
	if got != want {
		t.Errorf("SQL() = %q, want %q", got, want)
	}
}
