// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package safety_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/performance"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/safety"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func tsqlGuardContext(t *testing.T, sql string) *linter.Context {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("ParseWithDialect: %v", err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return linter.NewContext(sql, "<test>").WithAST(tree, nil)
}

func TestDropWithoutConditionTSQLGuards(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      int
	}{
		{"object_id_direct", "IF OBJECT_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t", 0},
		{"object_id_national_string", "IF OBJECT_ID(N'dbo.t', N'U') IS NOT NULL DROP TABLE dbo.t", 0},
		{"object_id_block", "IF OBJECT_ID('dbo.t', 'U') IS NOT NULL BEGIN DROP TABLE dbo.t; END", 0},
		{"exists_direct", "IF EXISTS (SELECT 1 FROM sys.tables WHERE name = 't') DROP TABLE dbo.t", 0},
		{"exists_national_string", "IF EXISTS (SELECT 1 FROM sys.tables WHERE name = N't') DROP TABLE dbo.t", 0},
		{"exists_block", "IF EXISTS (SELECT 1 FROM sys.tables) BEGIN DROP TABLE dbo.t; END", 0},
		{"object_id_any_arguments", "IF object_id(@name, @type) IS NOT NULL DROP VIEW dbo.v", 0},
		{"object_id_no_arguments", "IF OBJECT_ID() IS NOT NULL DROP INDEX ix", 0},
		{"unguarded_if", "IF @x = 1 DROP TABLE dbo.t", 1},
		{"else_not_guarded", "IF OBJECT_ID('dbo.t') IS NOT NULL SELECT 1 ELSE DROP TABLE dbo.t", 1},
		{"else_block_not_guarded", "IF EXISTS (SELECT 1) SELECT 1 ELSE BEGIN DROP TABLE dbo.t; END", 1},
		{"plain_drop", "DROP TABLE dbo.t", 1},
		{"plain_block", "BEGIN DROP TABLE dbo.t; END", 1},
		{"later_in_block", "IF OBJECT_ID('dbo.t') IS NOT NULL BEGIN SELECT 1; DROP TABLE dbo.t; END", 1},
		{"only_first_in_block", "IF OBJECT_ID('dbo.t') IS NOT NULL BEGIN DROP TABLE dbo.t; DROP TABLE dbo.t; END", 1},
		{"guard_only_its_branch", "IF OBJECT_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t ELSE DROP TABLE dbo.t", 1},
		{"else_if_guard", "IF @x = 1 SELECT 1 ELSE IF OBJECT_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t", 0},
		{"else_if_exists_guard", "IF @x = 1 DROP TABLE dbo.t ELSE IF EXISTS (SELECT 1) BEGIN DROP TABLE dbo.t; END", 1},
		{"else_if_unguarded", "IF OBJECT_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t ELSE IF @x = 1 DROP TABLE dbo.t", 1},
		{"not_exists", "IF NOT EXISTS (SELECT 1 FROM sys.tables) DROP TABLE dbo.t", 1},
		{"is_null", "IF OBJECT_ID('dbo.t') IS NULL DROP TABLE dbo.t", 1},
		{"other_function", "IF SOME_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t", 1},
		{"qualified_function", "IF dbo.OBJECT_ID('dbo.t') IS NOT NULL DROP TABLE dbo.t", 1},
		{"not_wrapper", "IF NOT (OBJECT_ID('dbo.t') IS NOT NULL) DROP TABLE dbo.t", 1},
		{"and_wrapper", "IF OBJECT_ID('dbo.t') IS NOT NULL AND @x = 1 DROP TABLE dbo.t", 1},
		{"nested_block_not_immediate", "IF OBJECT_ID('dbo.t') IS NOT NULL BEGIN BEGIN DROP TABLE dbo.t; END END", 1},
		{"nested_if_not_immediate", "IF OBJECT_ID('dbo.t') IS NOT NULL IF @x = 1 DROP TABLE dbo.t", 1},
		{"explicit_if_exists", "IF @x = 1 DROP TABLE IF EXISTS dbo.t", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := tsqlGuardContext(t, tc.sql)
			if strings.HasPrefix(tc.sql, "IF ") {
				if _, ok := ctx.AST.Statements[0].(*ast.IfStatement); !ok {
					t.Fatalf("statement = %T, want typed IF", ctx.AST.Statements[0])
				}
			}
			drops := 0
			for _, node := range ctx.Nodes() {
				switch node.(type) {
				case *ast.DropStatement, *ast.DropSequenceStatement:
					drops++
				}
			}
			if drops == 0 {
				t.Fatal("no typed DROP in parsed AST")
			}
			violations, err := safety.NewDropWithoutConditionRule().Check(ctx)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if len(violations) != tc.want {
				t.Fatalf("violations = %v, want %d", violations, tc.want)
			}
			for _, violation := range violations {
				if violation.Rule != "L013" {
					t.Errorf("rule = %q, want L013", violation.Rule)
				}
			}
		})
	}
}

func TestDropWithoutConditionTSQLPreservesLocations(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      models.Location
	}{
		// The DROP's own position, as main reports it in a typed block.
		{"drop", "IF @x = 1 BEGIN\n DROP TABLE dbo.t; END", models.Location{Line: 2, Column: 2}},
		{"block", "BEGIN\n DROP TABLE dbo.t; END", models.Location{Line: 2, Column: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			violations, err := safety.NewDropWithoutConditionRule().Check(tsqlGuardContext(t, tc.sql))
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if len(violations) != 1 {
				t.Fatalf("violations = %v, want one", violations)
			}
			if violations[0].Location != tc.want {
				t.Errorf("location = %v, want %v", violations[0].Location, tc.want)
			}
		})
	}
}

// SQL Server keeps DROP SEQUENCE opaque, so use typed trees to cover the other
// DROP statement type that L013 already checks and its existing source position.
func TestDropWithoutConditionTSQLSequenceGuards(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"direct", "direct", 0},
		{"block_first", "first", 0},
		{"block_later", "later", 1},
		{"else", "else", 1},
		{"unguarded", "unguarded", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pos := models.Location{Line: 3, Column: 5}
			drop := &ast.DropSequenceStatement{Name: &ast.Identifier{Name: "dbo.s"}, Pos: pos}
			branch := &ast.IfBranch{
				Condition: &ast.ExistsExpression{Subquery: &ast.SelectStatement{}},
				Then:      drop,
			}
			conditional := &ast.IfStatement{Branches: []*ast.IfBranch{branch}}
			switch tc.body {
			case "first":
				branch.Then = &ast.BlockStatement{Body: []ast.Statement{drop}}
			case "later":
				branch.Then = &ast.BlockStatement{Body: []ast.Statement{&ast.SelectStatement{}, drop}}
			case "else":
				branch.Then = &ast.SelectStatement{}
				conditional.Else = drop
			case "unguarded":
				branch.Condition = &ast.Identifier{Name: "@x"}
			}
			tree := &ast.AST{Statements: []ast.Statement{conditional}}
			ctx := linter.NewContext("", "<test>").WithAST(tree, nil)
			violations, err := safety.NewDropWithoutConditionRule().Check(ctx)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if len(violations) != tc.want {
				t.Fatalf("violations = %v, want %d", violations, tc.want)
			}
			if tc.want > 0 && violations[0].Location != pos {
				t.Errorf("location = %v, want %v", violations[0].Location, pos)
			}
		})
	}
}

func TestDropWithoutConditionTSQLTypedNilBranches(t *testing.T) {
	for _, tc := range []struct {
		name   string
		branch *ast.IfBranch
	}{
		{"nil_branch", nil},
		{"nil_exists", &ast.IfBranch{Condition: (*ast.ExistsExpression)(nil)}},
		{"nil_binary", &ast.IfBranch{Condition: (*ast.BinaryExpression)(nil)}},
		{"nil_block", &ast.IfBranch{
			Condition: &ast.ExistsExpression{Subquery: &ast.SelectStatement{}},
			Then:      (*ast.BlockStatement)(nil),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("Check panicked on a nil procedural child: %v", recovered)
				}
			}()
			tree := &ast.AST{Statements: []ast.Statement{
				&ast.IfStatement{Branches: []*ast.IfBranch{tc.branch}},
				&ast.DropStatement{ObjectType: "TABLE", Names: []string{"unguarded"}},
			}}
			ctx := linter.NewContext("", "<test>").WithAST(tree, nil)
			violations, err := safety.NewDropWithoutConditionRule().Check(ctx)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if len(violations) != 1 || violations[0].Message != "DROP TABLE unguarded is missing IF EXISTS" {
				t.Fatalf("violations = %v, want the unguarded DROP", violations)
			}
		})
	}
}

// Embedding a statement permits callers to provide additional AST nodes whose
// values are not comparable. L013 must only use DROP pointers as map keys.
type nonComparableGuardStatement struct {
	*ast.SelectStatement
	Values []string
}

func TestDropWithoutConditionTSQLNonComparableNode(t *testing.T) {
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("Check panicked on a non-comparable node: %v", recovered)
		}
	}()
	tree := &ast.AST{Statements: []ast.Statement{
		nonComparableGuardStatement{SelectStatement: &ast.SelectStatement{}},
		&ast.DropStatement{ObjectType: "TABLE", Names: []string{"unguarded"}},
	}}
	violations, err := safety.NewDropWithoutConditionRule().Check(linter.NewContext("", "<test>").WithAST(tree, nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(violations) != 1 || violations[0].Message != "DROP TABLE unguarded is missing IF EXISTS" {
		t.Fatalf("violations = %v, want the unguarded DROP", violations)
	}
}

// A guarded DROP exemption must not suppress unrelated rules in typed bodies.
func TestTSQLGuardOtherRulesStillVisitBodies(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		rule       linter.Rule
	}{
		{"delete", "DELETE FROM dbo.t", safety.NewDeleteWithoutWhereRule()},
		{"update", "UPDATE dbo.t SET x = 1", safety.NewUpdateWithoutWhereRule()},
		{"select_star", "SELECT * FROM dbo.t", performance.NewSelectStarRule()},
		{"full_scan", "SELECT id FROM dbo.t", performance.NewMissingWhereRule()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, wrapper := range []string{
				"IF @x = 1 %s",
				"IF @x = 1 SELECT 1 ELSE %s",
				"IF @x = 1 SELECT 1 ELSE IF @y = 2 BEGIN %s; END",
				"WHILE @x = 1 BEGIN %s; END",
				"IF OBJECT_ID('dbo.t') IS NOT NULL BEGIN DROP TABLE dbo.t; %s; END",
			} {
				t.Run(wrapper, func(t *testing.T) {
					sql := strings.Replace(wrapper, "%s", tc.body, 1)
					violations, err := tc.rule.Check(tsqlGuardContext(t, sql))
					if err != nil {
						t.Fatalf("Check: %v", err)
					}
					if len(violations) != 1 || violations[0].Rule != tc.rule.ID() {
						t.Fatalf("violations = %v, want one %s violation", violations, tc.rule.ID())
					}
				})
			}
		})
	}
}
