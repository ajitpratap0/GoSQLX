// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"
)

// Text handed out before a chunk is replaced must stay as it was, whatever is
// built after it.
func TestTextArena(t *testing.T) {
	var a textArena
	var got, want []string
	add := func(g, w string) { got, want = append(got, g), append(want, w) }
	for i := range 300 {
		s := fmt.Sprintf("name%d", i)
		add(a.join([]string{"dbo", s}, "."), "dbo."+s)
		add(a.copy([]byte(s)), s)
		if i%100 == 50 {
			long := strings.Repeat("x", maxTextChunk+i)
			add(a.copy([]byte(long)), long)
		}
	}
	add(a.copy(nil), "")
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("text %d is %q, want %q", i, got[i], want[i])
		}
	}
	if n := a.chunk.Cap(); n > 2*maxTextChunk {
		t.Errorf("the arena keeps a chunk of %d bytes, want about %d", n, maxTextChunk)
	}
}
