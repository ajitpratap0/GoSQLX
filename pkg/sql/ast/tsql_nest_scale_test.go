// Copyright 2026 GoSQLX Contributors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"strings"
	"testing"
)

// nestedBlocks builds BEGIN BEGIN ... PRINT 'x' ... END END with depth levels.
func nestedBlocks(depth int) Statement {
	var s Statement = &UtilityStatement{Kind: "PRINT", Text: "PRINT 'x'"}
	for range depth {
		s = &BlockStatement{Body: []Statement{s}}
	}
	return s
}

// TestTSQLNestedBlockRenderScales renders deeply nested blocks (deeper than
// the parser's recursion limit allows) and checks the exact text. Rendering
// is one linear pass plus a bounded last-line check per level, so a
// regression to a quadratic copy or an exponential re-render would show up
// as the test timing out under the package timeout.
func TestTSQLNestedBlockRenderScales(t *testing.T) {
	for _, depth := range []int{10, 1000, 5000} {
		got := nestedBlocks(depth).(*BlockStatement).SQL()
		want := strings.Repeat("BEGIN ", depth) + "PRINT 'x';" + strings.Repeat(" END;", depth-1) + " END"
		if got != want {
			t.Fatalf("depth %d: unexpected SQL (len %d, want %d)", depth, len(got), len(want))
		}
	}
}
