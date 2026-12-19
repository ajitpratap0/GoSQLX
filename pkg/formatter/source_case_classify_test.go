// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"fmt"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
)

// TestSourceCaseChangesClassifies pins how the oracle tells a word the
// renderer canonicalised from a pairing anomaly, on hand-made render-only
// outputs.
func TestSourceCaseChangesClassifies(t *testing.T) {
	cases := []struct {
		src, out string
		want     []classChange
	}{
		{"select x from t", "select x from t", nil},
		{"select extract(day from d) from t", "select EXTRACT(DAY from d) from t", []classChange{
			{word: "DAY", kind: changeCanonicalised, from: "DAY", to: "day"},
			{word: "EXTRACT", kind: changeCanonicalised, from: "EXTRACT", to: "extract"},
		}},
		{"select Foo from t", "select fOO from t", []classChange{{word: "FOO", kind: changeRecased, from: "fOO", to: "Foo"}}},
		// The renderer swapped two spellings of one class.
		{"select x, X from t", "select X, x from t", []classChange{{word: "X", kind: changeReordered, from: "X", to: "x"}}},
		// The renderer wrote an occurrence the source lacks before the
		// source's, or left one out.
		{"select x from t", "select X, x from t", []classChange{{word: "X", kind: changeAdded, from: "X", to: "x"}}},
		{"select x, X, x from t", "select X, x from t", []classChange{{word: "X", kind: changeDropped, from: "X", to: "x"}}},
		// A delimited output word is never changed.
		{"select x from t", `select "X" from t`, nil},
		// Added at the end: the pairing changes nothing.
		{"select x from t", "select x, X from t", nil},
	}
	for _, c := range cases {
		src, ok := sourceTokensIn(c.src, "postgresql")
		if !ok {
			t.Fatalf("tokenize %q", c.src)
		}
		got := sourceCaseChanges(c.out, src, "postgresql")
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%q -> %q:\n got %+v\nwant %+v", c.src, c.out, got, c.want)
		}
		if changed := formatter.RestoreSourceCase(c.out, src, "postgresql") != c.out; changed != (len(got) > 0) {
			t.Errorf("%q -> %q: RestoreSourceCase changes it: %v, classes found: %v", c.src, c.out, changed, got)
		}
	}
}
