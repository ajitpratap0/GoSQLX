// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLOperatorTree(t *testing.T) {
	stmt, tree := parseSelectWithDialect(t,
		"SELECT @ -5, |/ 25, ||/ 27, @@ box '((0,0),(2,2))', ?- lseg '((0,0),(2,2))', # path '((1,0),(0,1))', a ~~* b ^@ c + d = e FROM t ORDER BY a USING ~<~",
		keywords.DialectPostgreSQL)
	defer ast.ReleaseAST(tree)

	for i, want := range []ast.UnaryOperator{ast.PGAbs, ast.PGSquareRoot, ast.PGCubeRoot} {
		u, ok := stmt.Columns[i].(*ast.UnaryExpression)
		if !ok || u.Operator != want {
			t.Fatalf("column %d = %#v, want %s", i, stmt.Columns[i], want)
		}
	}
	for i, want := range []string{"@@", "?-", "#"} {
		u, ok := stmt.Columns[i+3].(*ast.PrefixOperatorExpression)
		if !ok || u.Operator != want || len(u.Children()) != 1 {
			t.Fatalf("column %d = %#v, want prefix %s", i+3, stmt.Columns[i+3], want)
		}
	}
	comparison := stmt.Columns[6].(*ast.BinaryExpression)
	prefix := comparison.Left.(*ast.BinaryExpression)
	pattern := prefix.Left.(*ast.BinaryExpression)
	arithmetic := prefix.Right.(*ast.BinaryExpression)
	if comparison.Operator != "=" || prefix.Operator != "^@" || pattern.Operator != "~~*" || arithmetic.Operator != "+" {
		t.Fatalf("wrong precedence in %#v", comparison)
	}
	if got := stmt.OrderBy[0].UsingOperator; got != "~<~" {
		t.Fatalf("sort operator = %q", got)
	}
}

func TestCoveragePostgreSQLCustomOperatorDialect(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectSQLServer, keywords.DialectDuckDB} {
		for _, sql := range []string{"SELECT a <+> b", "SELECT <#> x", "SELECT a ORDER BY a USING ~<~", "SELECT array_agg(a ORDER BY a USING <)"} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}

func TestCoveragePostgreSQLQualifiedAndQuantifiedOperators(t *testing.T) {
	tree := parseCoveragePostgres(t, `SELECT OPERATOR("My.Schema".@@) box '((0,0),(1,1))', a ~~* ANY (ARRAY['x%']) FROM t ORDER BY a USING OPERATOR("My.Schema".~<~)`)
	stmt := tree.Statements[0].(*ast.SelectStatement)
	prefix := stmt.Columns[0].(*ast.PrefixOperatorExpression)
	if prefix.Qualified == nil || prefix.Qualified.String() != `OPERATOR("My.Schema".@@)` {
		t.Fatalf("qualified prefix = %#v", prefix.Qualified)
	}
	quantified := stmt.Columns[1].(*ast.AnyAllExpression)
	if quantified.Operator != "~~*" || quantified.Quantifier != "ANY" {
		t.Fatalf("quantified comparison = %#v", quantified)
	}
	sort := stmt.OrderBy[0].Expression.(*ast.QualifiedSortExpression)
	if sort.Operator == nil || sort.Operator.String() != `OPERATOR("My.Schema".~<~)` {
		t.Fatalf("qualified sort operator = %#v", sort.Operator)
	}
}
