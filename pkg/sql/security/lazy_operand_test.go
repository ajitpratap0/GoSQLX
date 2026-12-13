// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"strings"
	"testing"
)

// lazyOperandCases exercise the operands the text scanner compares without
// building their text up front: column paths with quotes, upper case or
// spacing (compared through samePath) and string literals with doubled quotes
// (resolved by constVal.unescaped). taut is whether ScanSQL reports a
// tautology; the expectations are those of the eager implementation.
var lazyOperandCases = []struct {
	name string
	sql  string
	taut bool
}{
	{"upper-case column", "SELECT * FROM t WHERE a = 1 OR ID = id", true},
	{"upper-case path", "SELECT * FROM t WHERE a = 1 OR T.ID = t.id", true},
	{"spaced path", "SELECT * FROM t WHERE a = 1 OR t . id = t.id", true},
	{"quoted path", `SELECT * FROM t WHERE a = 1 OR "T"."Id" = t.id`, true},
	{"bracket path", "SELECT * FROM t WHERE a = 1 OR [t].[id] = T.ID", true},
	{"quoted dot equals two parts", `SELECT * FROM t WHERE a = 1 OR "a.b" = a.B`, true},
	{"different paths", "SELECT * FROM t WHERE a = 1 OR T.ID = t.idx", false},
	{"different part count", "SELECT * FROM t WHERE a = 1 OR S.T.ID = t.id", false},
	{"column between is not constant", "SELECT * FROM t WHERE a = 1 OR X BETWEEN x AND X", false},
	{"path then call", "SELECT * FROM t WHERE a = 1 OR T.F() = T.F()", false},
	{"doubled quotes equal", "SELECT * FROM t WHERE a = 1 OR 'O''Brien' = 'o''brien'", true},
	{"doubled quotes differ", "SELECT * FROM t WHERE a = 1 OR 'O''Brien' = 'O''Brian'", false},
	{"doubled quote against single", "SELECT * FROM t WHERE a = 1 OR 'a''b' = 'a''''b'", false},
	{"doubled quotes like", "SELECT * FROM t WHERE a = 1 OR 'it''s' LIKE 'IT''%'", true},
	{"doubled quotes in list", "SELECT * FROM t WHERE a = 1 OR 'x''y' IN ('a', 'X''Y')", true},
	{"doubled quotes numeric", "SELECT * FROM t WHERE a = 1 OR '1''' = 1", false},
}

func TestScanSQL_LazyOperands(t *testing.T) {
	sc := NewScanner()
	for _, tc := range lazyOperandCases {
		t.Run(tc.name, func(t *testing.T) {
			got := false
			for _, f := range sc.ScanSQL(tc.sql).Findings {
				if f.Pattern == PatternTautology && strings.HasPrefix(f.Description, "Always-true condition") {
					got = true
				}
			}
			if got != tc.taut {
				t.Errorf("tautology reported = %v, want %v for %q", got, tc.taut, tc.sql)
			}
		})
	}
}

// The tautology check runs on every statement of a script, so its operands
// and assignment-context scratch must not allocate per statement: a script of
// 1000 statements allocates about as much as one of 10 (the result and the
// buffers' growth, which the pool keeps).
func TestScanSQLPerStatementAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts differ under the race detector")
	}
	const stmt = "UPDATE T SET A = A + 1 WHERE Orders.ID = o.Id AND 'O''Brien' = NAME AND 1;\n"
	s := NewScanner()
	allocs := func(n int) float64 {
		sql := strings.Repeat(stmt, n)
		s.ScanSQL(sql) // fill the pools for this size
		return testing.AllocsPerRun(10, func() { s.ScanSQL(sql) })
	}
	small, large := allocs(10), allocs(1000)
	if large > small+8 {
		t.Errorf("ScanSQL allocations grow with statements: 10 statements %v, 1000 statements %v", small, large)
	}
}
