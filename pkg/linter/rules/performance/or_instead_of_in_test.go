// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package performance_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/performance"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestOrInsteadOfInUnsafeChains(t *testing.T) {
	l := linter.New(performance.NewOrInsteadOfInRule())
	l.SetDialect(keywords.DialectMySQL)
	for _, tc := range []struct {
		where    string
		findings int
	}{
		{"a.x=1 OR b.x=2 OR a.x=3", 0},
		{"x=1 OR t.x=2 OR x=3", 0},
		{"x=1 OR x='2' OR x=3", 1},
		{"x=1 OR x=NULL OR x=3", 1},
		{"x=1 OR x=y OR x=3", 1},
		{"x=1 OR x=2 OR x=f(3)", 1},
		{"x=1 OR x=2 OR x=?", 1},
		{"x=1 OR x=2 OR x=3 OR x", 1},
		{"x=1 OR x=2 OR x=3 AND y=4 OR x=5", 1},
		{"NOT x=1 OR x=2 OR x=3 OR x=4", 1},
		{"x=1 OR x=2 /* keep */ OR x=3", 1},
		{"x=1 -- keep\r\n OR x=2 OR x=3", 1},
		{"x='a' OR x='b' OR x='c' /* keep */ 'd'", 1},
	} {
		t.Run(tc.where, func(t *testing.T) {
			sql := "SELECT * FROM t WHERE " + tc.where
			before := l.LintString(sql, "")
			if before.SyntaxError() != nil || len(before.Violations) != tc.findings {
				t.Fatalf("got %+v, %v", before.Violations, before.SyntaxError())
			}
			for _, v := range before.Violations {
				if v.CanAutoFix {
					t.Errorf("unsafe finding marked fixable: %+v", v)
				}
			}
			if got, err := l.Fix(sql); err != nil || got != sql {
				t.Fatalf("Fix = %q, %v", got, err)
			}
		})
	}
}
