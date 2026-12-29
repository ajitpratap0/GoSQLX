// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import "testing"

// TestNormalizeCommentText checks that no line ending inside a line comment
// ends it, which would turn the rest of its text into SQL.
func TestNormalizeCommentText(t *testing.T) {
	for in, want := range map[string]string{
		"-- a\r":                "-- a",
		"-- a\rDROP TABLE t":    "-- a DROP TABLE t",
		"-- a\rDROP TABLE t\r":  "-- a DROP TABLE t",
		"# a\rDROP TABLE t\r":   "# a DROP TABLE t",
		"/* a\r\nb\rc */":       "/* a\nb\nc */",
		"-- nothing to replace": "-- nothing to replace",
	} {
		if got := normalizeCommentText(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
