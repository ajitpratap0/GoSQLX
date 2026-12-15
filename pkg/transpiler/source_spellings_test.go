// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import "testing"

// TestTranspileWritesStandardForms pins that spellings the formatter keeps
// for the source dialect (#1049) are written in the standard form for
// another target: the target's parser may not know them, and names take the
// target's delimiters.
func TestTranspileWritesStandardForms(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "DISTINCTROW", from: dMySQL, to: dPostgres,
			sql:  "SELECT DISTINCTROW a FROM t",
			want: "SELECT DISTINCT a FROM t"},
		{name: "SELECT UNIQUE", from: dOracle, to: dPostgres,
			sql:  "SELECT UNIQUE a FROM t",
			want: "SELECT DISTINCT a FROM t"},
		{name: "adjacent string literals", from: dMySQL, to: dPostgres,
			sql:  "SELECT 'a' 'b'",
			want: "SELECT 'ab'"},
		{name: "statements without semicolons", from: dSQLServer, to: dPostgres,
			sql:  "SELECT 1\nSELECT 2",
			want: "SELECT 1;\nSELECT 2"},
		{name: "LIMIT offset, count", from: dMySQL, to: dPostgres,
			sql:  "SELECT a FROM t LIMIT 5, 10",
			want: "SELECT a FROM t LIMIT 10 OFFSET 5"},
		{name: "MAXVALUE partition bound", from: dMySQL, to: dOracle,
			sql:  "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p VALUES LESS THAN MAXVALUE)",
			want: "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p VALUES LESS THAN (MAXVALUE))"},
		{name: "double-quoted name", from: dMySQL, to: dPostgres,
			sql:  `UPDATE t SET "a" = 1`,
			want: "UPDATE t SET a = 1"},
	})
}
