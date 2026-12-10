// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package linter_test

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// SQL Server BEGIN...END and TRY...CATCH blocks parse to typed nodes, so the
// AST rules check the statements inside them, as they do at top level. On
// v1.18.2 a block was one verbatim statement and these rules saw nothing.
func TestLintChecksStatementsInsideTSQLBlocks(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want []string
	}{
		{"BEGIN UPDATE t4 SET a = 1 END", []string{"L012"}},
		{"BEGIN TRY DELETE FROM t2 END TRY BEGIN CATCH DROP TABLE t3 END CATCH", []string{"L011", "L013"}},
		{"BEGIN DROP TABLE dbo.t1 END", []string{"L013"}},
		{"BEGIN SELECT * FROM t5 END", []string{"L016", "L017"}},
		{"BEGIN UPDATE t4 SET a = 1 WHERE id = 2 END", nil},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			res, err := gosqlx.LintWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("lint: %v", err)
			}
			var got []string
			for _, v := range res.Violations {
				got = append(got, v.Rule)
			}
			slices.Sort(got)
			for _, rule := range tc.want {
				if !slices.Contains(got, rule) {
					t.Errorf("missing %s in %v", rule, got)
				}
			}
			if tc.want == nil && slices.ContainsFunc(got, func(r string) bool { return r == "L011" || r == "L012" || r == "L013" }) {
				t.Errorf("unexpected DML/DDL findings %v", got)
			}
		})
	}
}
