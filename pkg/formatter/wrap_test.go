// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"testing"
)

func TestLineWidth(t *testing.T) {
	for _, tc := range []struct {
		name, dialect, sql, want string
		width                    int
	}{
		{name: "fits", width: 40, sql: "select a, b from t", want: "SELECT a, b\nFROM t"},
		{name: "exactly the width", width: 12, sql: "select aa, b from t", want: "SELECT aa, b\nFROM t"},
		{name: "one over", width: 11, sql: "select aa, b from t", want: "SELECT aa,\n  b\nFROM t"},
		{name: "last line leaves room for ;", width: 13, sql: "select a from t order by a, b", want: "SELECT a\nFROM t\nORDER BY a,\n  b"},
		{name: "commas fill the line", width: 20, sql: "select aaaa, bbbb, cccc, dddd, eeee, ffff from t",
			want: "SELECT aaaa, bbbb,\n  cccc, dddd, eeee,\n  ffff\nFROM t"},
		{name: "each AND and OR starts a line", width: 20, sql: "select 1 from t where a = 1 and b = 2 or c = 3",
			want: "SELECT 1\nFROM t\nWHERE a = 1\n  AND b = 2\n  OR c = 3"},
		{name: "outermost first", width: 30, sql: "select 1 from t where (a = 1 or b = 2) and f(x, y) = 3",
			want: "SELECT 1\nFROM t\nWHERE (a = 1 OR b = 2)\n  AND f(x, y) = 3"},
		{name: "nested", width: 20, sql: "select 1 from t where a = 1 and b in (111, 222, 333, 444)",
			want: "SELECT 1\nFROM t\nWHERE a = 1\n  AND b IN (111,\n    222, 333, 444)"},
		{name: "BETWEEN keeps its AND", width: 24, sql: "select 1 from t where a between 1 and 2 and b = 3",
			want: "SELECT 1\nFROM t\nWHERE a BETWEEN 1 AND 2\n  AND b = 3"},
		{name: "BETWEEN inside CASE", width: 24, sql: "select case when a between 1 and 2 and bbbbbbbb = 3 then 1 else 2 end from t",
			want: "SELECT CASE WHEN a BETWEEN 1 AND 2\n  AND bbbbbbbb = 3 THEN 1 ELSE 2 END\nFROM t"},
		{name: "BETWEEN around a subquery", width: 24, sql: "select 1 from t where a between (select min(x) from u where y = 1 and z = 2) and 100 and c = 3",
			want: "SELECT 1\nFROM t\nWHERE a BETWEEN (SELECT min(x) FROM u WHERE y = 1\n    AND z = 2) AND 100\n  AND c = 3"},
		{name: "nowhere to break", width: 10, sql: "select aaaaaaaaaaaaaaaaaaaa from t", want: "SELECT aaaaaaaaaaaaaaaaaaaa\nFROM t"},
		{name: "text in quotes", width: 10, sql: "select 'a, b and c, d or e', \"x, y\" from t",
			want: "SELECT 'a, b and c, d or e',\n  \"x, y\"\nFROM t"},
		{name: "characters, not bytes", width: 17, sql: "select 'ééééé', b from t", want: "SELECT 'ééééé', b\nFROM t"},
		{name: "a column named go", dialect: "sqlserver", width: 10, sql: "select aaaaaaaa, go, b from t",
			want: "SELECT aaaaaaaa, go,\n  b\nFROM t"},
		{name: "CREATE OR REPLACE", width: 10, sql: "create or replace view v as select 1", want: "CREATE OR REPLACE VIEW v AS\nSELECT 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := New(Options{Uppercase: true, Dialect: tc.dialect, LineWidth: tc.width}).Format(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want+";" {
				t.Errorf("width %d:\ngot\n%s\nwant\n%s", tc.width, got, tc.want+";")
			}
		})
	}
}

// Compact output is one line, whatever the width.
func TestLineWidthCompact(t *testing.T) {
	const sql = "SELECT aaaa, bbbb, cccc FROM t"
	got, err := New(Options{Compact: true, LineWidth: 10}).Format(sql)
	if err != nil || got != sql {
		t.Errorf("Format = %q, %v", got, err)
	}
}
