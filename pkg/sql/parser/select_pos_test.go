// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// selectPosCollector records SelectStatement.Pos as "line:column" in walk order.
type selectPosCollector struct{ out *[]string }

func (v selectPosCollector) Visit(n ast.Node) (ast.Visitor, error) {
	if s, ok := n.(*ast.SelectStatement); ok && s != nil {
		*v.out = append(*v.out, fmt.Sprintf("%d:%d", s.Pos.Line, s.Pos.Column))
	}
	return v, nil
}

// TestSelectStatementPos pins the rule documented on ast.SelectStatement.Pos:
// the SELECT keyword, nested and parenthesised queries included, except for a
// whole top-level statement in parentheses, which starts at its "(" (as on
// main).
func TestSelectStatementPos(t *testing.T) {
	tests := []struct {
		sql  string
		want []string
	}{
		{"SELECT 1", []string{"1:1"}},
		// Top-level statement in parentheses: the "(" where it starts.
		{"(SELECT 1)", []string{"1:1"}},
		{"((SELECT 1))", []string{"1:1"}},
		{"(SELECT 1) ORDER BY 1", []string{"1:1"}},
		{"  (WITH c AS (SELECT 1) SELECT * FROM c)", []string{"1:3", "1:15"}},
		// Set operation operands and nested queries: the SELECT keyword.
		{"(SELECT 1) UNION (SELECT 2)", []string{"1:2", "1:19"}},
		{"SELECT 1 UNION (SELECT 2)", []string{"1:1", "1:17"}},
		{"SELECT * FROM (SELECT 1) t", []string{"1:1", "1:16"}},
		{"SELECT * FROM ((SELECT 1)) t", []string{"1:1", "1:17"}},
		{"SELECT (SELECT 1)", []string{"1:1", "1:9"}},
		{"SELECT 1 FROM t WHERE a IN (SELECT 1)", []string{"1:1", "1:29"}},
		{"INSERT INTO t (SELECT 1)", []string{"1:16"}},
		{"CREATE VIEW v AS (SELECT 1)", []string{"1:19"}},
		// After an unparenthesised WITH clause: the SELECT that follows it.
		{"WITH c AS (SELECT 1) SELECT * FROM c", []string{"1:22", "1:12"}},
	}
	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tt.sql, "postgresql")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			var got []string
			for _, st := range tree.Statements {
				if err := ast.Walk(selectPosCollector{&got}, st); err != nil {
					t.Fatalf("walk: %v", err)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("SelectStatement positions = %v, want %v", got, tt.want)
			}
		})
	}
}
