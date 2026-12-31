// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestOperatorBindingFormat(t *testing.T) {
	for _, tc := range []struct{ from, to, sql, want string }{
		{"sqlserver", "postgresql", "SELECT n = a FROM t", "SELECT a AS n FROM t"},
		{"sqlite", "postgresql", "SELECT 1+2||3", "SELECT 1 + (2 || 3)"},
		{"sqlite", "mysql", "SELECT 1|2&4, 5 & 3 << 1", "SELECT (1 | 2) & 4, (5 & 3) << 1"},
		{"mysql", "sqlite", "SELECT 1|2&4, 5 & 3 << 1", "SELECT 1 | (2 & 4), 5 & (3 << 1)"},
		{"oracle", "postgresql", "SELECT 1||2-3 FROM dual", "SELECT (1 || 2) - 3 FROM dual"},
		{"postgresql", "oracle", "SELECT 1||2-3 FROM dual", "SELECT 1 || (2 - 3) FROM dual"},
		{"postgresql", "snowflake", `SELECT ts AT TIME ZONE tz COLLATE "C" FROM t`, `SELECT ts AT TIME ZONE (tz COLLATE "C") FROM t`},
		{"snowflake", "postgresql", `SELECT ts AT TIME ZONE tz COLLATE "C" FROM t`, `SELECT (ts AT TIME ZONE tz) COLLATE "C" FROM t`},
	} {
		t.Run(tc.from+"-"+tc.to, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, keywords.SQLDialect(tc.from))
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			before := tree.SQL()
			opts := ast.CompactStyle()
			opts.SourceDialect, opts.Dialect = tc.from, tc.to
			got, err := formatter.FormatASTChecked(tree, opts)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
			if after := tree.SQL(); after != before {
				t.Fatalf("rendering changed %q to %q", before, after)
			}
			target, err := parser.ParseWithDialect(got, keywords.SQLDialect(tc.to))
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(target)
			opts.SourceDialect = tc.to
			if next, err := formatter.FormatASTChecked(target, opts); err != nil || next != got {
				t.Fatalf("second pass %q (%v), want %q", next, err, got)
			}
		})
	}
}
