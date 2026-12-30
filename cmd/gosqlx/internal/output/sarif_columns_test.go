// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package output

import "testing"

func TestColumnCounter(t *testing.T) {
	// Positions are asked for in this order, so some go back.
	c := newColumnCounter([]byte("aé😀b\nxy\n\xff\xfez"))
	for _, tc := range []struct{ line, col, want int }{
		{1, 1, 1}, {1, 2, 2}, {1, 4, 3}, {1, 8, 5},
		{1, 9, 6},            // end of the line
		{1, 10, 0},           // past it
		{2, 3, 3}, {1, 4, 3}, // back to an earlier line
		{3, 3, 3},            // each invalid byte is one unit
		{3, 4, 4}, {3, 5, 0}, // end of the input, and past it
		{4, 1, 0},            // no such line
		{0, 1, 0}, {1, 0, 0}, // no position
	} {
		if got := c.column(tc.line, tc.col); got != tc.want {
			t.Errorf("column(%d, %d) = %d, want %d", tc.line, tc.col, got, tc.want)
		}
	}
}
