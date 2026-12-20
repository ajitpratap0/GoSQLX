// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestParse_QueryParensRecorded checks how parentheses around a whole query
// are recorded: inside a clause tail they count as outer parentheses, and a
// WITH clause written before them is marked as such.
func TestParse_QueryParensRecorded(t *testing.T) {
	tests := []struct {
		sql                 string
		parens, outerParens int32
		withBefore          bool
	}{
		{"(SELECT 1 UNION SELECT 2) ORDER BY 1", 1, 0, false},
		{"(((SELECT 1 UNION SELECT 2) ORDER BY 1))", 1, 2, false},
		{"WITH c AS (SELECT 1) (SELECT 1 UNION SELECT 2) ORDER BY 1", 1, 0, true},
		{"(((SELECT a FROM t) ORDER BY 1))", 1, 2, false},
		{"WITH c AS (SELECT 1) (SELECT * FROM c) ORDER BY 1", 1, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tt.sql, keywords.DialectPostgreSQL)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			var parens, outer int32
			var withBefore bool
			switch q := tree.Statements[0].(type) {
			case *ast.SetOperation:
				parens, outer, withBefore = q.Parens, q.OuterParens, q.WithBeforeParens
			case *ast.SelectStatement:
				x := q.Extras
				if x == nil {
					t.Fatal("no parentheses recorded")
				}
				parens, outer, withBefore = int32(x.Parens), int32(x.OuterParens), x.WithBeforeParens
			default:
				t.Fatalf("got %T", tree.Statements[0])
			}
			if parens != tt.parens || outer != tt.outerParens || withBefore != tt.withBefore {
				t.Errorf("Parens, OuterParens, WithBeforeParens = %d, %d, %v; want %d, %d, %v",
					parens, outer, withBefore, tt.parens, tt.outerParens, tt.withBefore)
			}
			if got := tree.SQL(); got != tt.sql {
				t.Errorf("SQL() = %q, want %q", got, tt.sql)
			}
		})
	}
}

// TestParse_SecondTailAfterParenthesizedQuery: a parenthesized set
// operation with its own ORDER BY/LIMIT has no node for a second tail.
func TestParse_SecondTailAfterParenthesizedQuery(t *testing.T) {
	_, err := parser.ParseWithDialect("((SELECT 1 UNION SELECT 2) ORDER BY 1) LIMIT 1", keywords.DialectPostgreSQL)
	if err == nil || !strings.Contains(err.Error(), "parenthesized query that has its own") {
		t.Fatalf("err = %v, want the unsupported second tail error", err)
	}
}
