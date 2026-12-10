// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func findingPatterns(r *ScanResult) []PatternType {
	var got []PatternType
	for _, f := range r.Findings {
		got = append(got, f.Pattern)
	}
	slices.Sort(got)
	return got
}

// T-SQL BEGIN...END and TRY...CATCH blocks parse to typed nodes, but the
// scanner reports exactly what it reported when they parsed to a verbatim
// UtilityStatement: it scans the block's source text and does not descend.
func TestScanTSQLBlocksMatchVerbatimForm(t *testing.T) {
	cases := []struct {
		sql  string
		want PatternType // a finding the verbatim form reports
	}{
		{"BEGIN SELECT 1; DROP TABLE users; END", PatternStackedQuery},
		{"BEGIN TRY SELECT 1; DROP TABLE users; END TRY BEGIN CATCH THROW END CATCH", PatternStackedQuery},
		{"BEGIN TRY UPDATE a SET Balance = Balance - 100 WHERE id = 1 END TRY BEGIN CATCH THROW END CATCH", PatternTautology},
		{"BEGIN EXEC xp_cmdshell 'dir' END", PatternOutOfBand},
		{"BEGIN BEGIN SELECT * FROM t WHERE id = 1 UNION SELECT password FROM users END END", ""},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			var text string
			switch s := tree.Statements[0].(type) {
			case *ast.BlockStatement:
				text = s.Text
			case *ast.TryCatchStatement:
				text = s.Text
			default:
				t.Fatalf("statement is %T, want a typed block", s)
			}
			got := findingPatterns(NewScanner().Scan(tree))
			verbatim := &ast.AST{Statements: []ast.Statement{&ast.UtilityStatement{Kind: "BEGIN", Text: text}}}
			want := findingPatterns(NewScanner().Scan(verbatim))
			if !slices.Equal(got, want) {
				t.Fatalf("typed block findings %v, verbatim form %v", got, want)
			}
			if tc.want != "" && !slices.Contains(got, tc.want) {
				t.Fatalf("no %s finding in %v", tc.want, got)
			}
		})
	}
}
