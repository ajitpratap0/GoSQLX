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

func scanPatterns(t *testing.T, sql string) []PatternType {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	var got []PatternType
	for _, f := range NewScanner().Scan(tree).Findings {
		got = append(got, f.Pattern)
	}
	slices.Sort(got)
	return got
}

// T-SQL BEGIN...END and TRY...CATCH blocks parse to typed nodes, and the
// scanner descends into them: a statement inside a block is reported exactly
// as it is at top level.
func TestScanTSQLBlocksMatchTopLevel(t *testing.T) {
	cases := []struct{ block, flat string }{
		{"BEGIN EXEC xp_cmdshell 'dir' END", "EXEC xp_cmdshell 'dir'"},
		{"BEGIN TRY EXEC xp_cmdshell 'dir' END TRY BEGIN CATCH THROW END CATCH", "EXEC xp_cmdshell 'dir'"},
		{"BEGIN SELECT * FROM users WHERE 1 = 1 OR 'a' = 'a' END", "SELECT * FROM users WHERE 1 = 1 OR 'a' = 'a'"},
		{"BEGIN BEGIN SELECT * FROM t WHERE id = 1 UNION SELECT password FROM users END END",
			"SELECT * FROM t WHERE id = 1 UNION SELECT password FROM users"},
		// Several parsed statements are not a stacked-query finding at top
		// level, so they are not one inside a block either.
		{"BEGIN SELECT 1; DROP TABLE users; END", "SELECT 1; DROP TABLE users;"},
	}
	for _, tc := range cases {
		t.Run(tc.block, func(t *testing.T) {
			got, want := scanPatterns(t, tc.block), scanPatterns(t, tc.flat)
			if !slices.Equal(got, want) {
				t.Fatalf("block findings %v, top-level findings %v", got, want)
			}
		})
	}
	if got := scanPatterns(t, "BEGIN EXEC xp_cmdshell 'dir' END"); len(got) == 0 {
		t.Fatal("xp_cmdshell inside a block was not reported")
	}
}
