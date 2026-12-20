// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package spellgate_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// TestCommentsStable checks which comments the formatter writes back as
// the same comment: all but a line comment holding a CR before its end.
func TestCommentsStable(t *testing.T) {
	cases := []struct {
		texts []string
		want  bool
	}{
		{nil, true},
		{[]string{"-- a", "/* b */", "# c"}, true},
		{[]string{"-- a\r"}, true},          // CRLF terminator, trimmed
		{[]string{"# a\r"}, true},           // becomes a blank line, no word moves
		{[]string{"/* a\r b\r\n */"}, true}, // still one block comment
		{[]string{"-- a", "--\r b "}, false},
		{[]string{"# a\r b"}, false},
	}
	for _, c := range cases {
		comments := make([]models.Comment, len(c.texts))
		for i, text := range c.texts {
			comments[i].Text = text
		}
		if got := spellgate.CommentsStable(comments); got != c.want {
			t.Errorf("CommentsStable(%q) = %v, want %v", c.texts, got, c.want)
		}
	}
}
