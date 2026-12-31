// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
)

// A width changes only spaces between tokens, a line that is still too long
// has no place left to break at, and formatting the result again changes
// nothing.
func TestLineWidthCorpus(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	const width = 40
	wrapped := 0
	for i, stmt := range set.All() {
		if testing.Short() && i%5 != 0 {
			continue
		}
		plain, err := formatter.New(formatter.Options{Dialect: stmt.Dialect}).Format(stmt.SQL)
		if err != nil {
			continue
		}
		f := formatter.New(formatter.Options{Dialect: stmt.Dialect, LineWidth: width})
		got, err := f.Format(stmt.SQL)
		if err != nil {
			t.Errorf("%s: %v", stmt.Key(), err)
			continue
		}
		if got == plain {
			continue
		}
		wrapped++
		if a, b := strings.Fields(plain), strings.Fields(got); !slices.Equal(a, b) {
			t.Errorf("%s: more than spacing changed:\n%s\n--- with a width:\n%s", stmt.Key(), plain, got)
		}
		again, err := f.Format(got)
		if err != nil || again != got {
			t.Errorf("%s: not stable (%v):\n%s\n--- formatted again:\n%s", stmt.Key(), err, got, again)
		}
		breaks, err := formatter.LineBreaks(got, stmt.Dialect)
		if err != nil {
			t.Errorf("%s: %v", stmt.Key(), err)
			continue
		}
		start := 0
		for line := range strings.Lines(got) {
			end := start + len(line)
			if utf8.RuneCountInString(strings.TrimRight(line, "\n;")) > width {
				if strings.HasPrefix(line, "IF ") {
					start = end
					continue // T-SQL control flow is kept as written
				}
				for _, at := range breaks {
					if at > start && at < end && !strings.Contains(line, "--") && !strings.Contains(line, "/*") {
						t.Errorf("%s: line can still be broken at %d: %q", stmt.Key(), at-start, line)
						break
					}
				}
			}
			start = end
		}
	}
	if wrapped < 100 {
		t.Errorf("only %d statements were wrapped", wrapped)
	}
	t.Logf("%d statements wrapped", wrapped)
}
