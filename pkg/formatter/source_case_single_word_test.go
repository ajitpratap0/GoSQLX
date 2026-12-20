// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate/recase"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// singleWordModes are the format modes TestFormat_SourceCaseSingleWord
// checks: the library default (the benchmarked hot path) and the Formatter.
func singleWordModes() []sourceCaseMode {
	var out []sourceCaseMode
	for _, m := range sourceCaseModes() {
		if m.name == "lib-default" || m.name == "formatter-readable" {
			out = append(out, m)
		}
	}
	return out
}

// countWords returns how many words recase.Numbered numbers in sql.
func countWords(sql, dialect string) int {
	n := 0
	recase.Numbered(sql, dialect, func(k, _ int, c byte) byte {
		if k >= n {
			n = k + 1
		}
		return c
	})
	return n
}

// formatCertified formats sql with mode in SkipRestore mode and reports
// the render-only output and whether the parse certified it.
func formatCertified(mode sourceCaseMode, sql, dialect string) (out string, certified bool, err error) {
	defer spellgate.Set(spellgate.SkipRestore)()
	_, n := spellgate.CountCertified(func() {
		out, err = mode.format(sql, dialect)
	})
	return out, n > 0, err
}

// TestFormat_SourceCaseSingleWord checks the certification of the format
// parse one word at a time. Every corpus statement is upper-cased and, when
// that certifies, formatted again with each of its words in lower case alone:
// a parse that still certifies must give render-only output that
// RestoreSourceCase leaves unchanged. Lowering every word at once (the
// oracle's lower variant) fails certification at the first word a site
// notes, hiding a word no site notes; one word at a time, a canonicalised
// word the parser does not note is the only lower-case word of its
// statement, so the missing note fails here.
func TestFormat_SourceCaseSingleWord(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus x word sweep; runs in task test and task check")
	}
	files := sourceCaseCorpus(t)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	modes := singleWordModes()
	upper := recase.Variants[2]
	if upper.Name != "upper" {
		t.Fatalf("recase.Variants[2] is %q, want upper", upper.Name)
	}
	type miss struct{ file, dialect, mode, word, input, output, restored string }
	misses := map[string]miss{} // by word, the shortest input
	statements, certified, variants := 0, 0, 0
	for k, name := range names {
		if !racedetect.Keep(k, sourceCaseRaceStride) {
			continue
		}
		d := sourceCaseDialects[corpusDialect(name)]
		for _, unit := range gosqlx.SplitStatements(files[name], d) {
			base := recase.Words(unit, d, upper.Fold)
			for _, mode := range modes {
				statements++
				if _, ok, err := formatCertified(mode, base, d); err != nil || !ok {
					continue
				}
				certified++
				words := countWords(base, d)
				for w := 0; w < words; w++ {
					sql := recase.Numbered(base, d, func(n, _ int, c byte) byte {
						if n == w {
							return recase.Lower(c)
						}
						return c
					})
					if sql == base {
						continue
					}
					variants++
					out, ok, err := formatCertified(mode, sql, d)
					if err != nil || !ok {
						continue
					}
					src, srcOK := sourceTokensIn(sql, d)
					if !srcOK {
						continue
					}
					restored := formatter.RestoreSourceCase(out, src, d)
					if restored == out {
						continue
					}
					word := wordAt(sql, d, w)
					if m, seen := misses[strings.ToUpper(word)]; !seen || len(sql) < len(m.input) {
						misses[strings.ToUpper(word)] = miss{name, d, mode.name, word, sql, out, restored}
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(misses))
	for w := range misses {
		keys = append(keys, w)
	}
	sort.Strings(keys)
	for _, w := range keys {
		m := misses[w]
		t.Errorf("certified with %q in lower case, but RestoreSourceCase changes the output: %s [%s/%s]\ninput:\n%s\nrender-only:\n%s\nrestored:\n%s",
			m.word, m.file, m.dialect, m.mode, m.input, m.output, m.restored)
	}
	if statements == 0 || certified == 0 {
		t.Fatalf("%d statement formats, %d certified: the corpus walk is broken", statements, certified)
	}
	t.Logf("%d statement formats, %d certified upper-case; %d single-word variants; %d words missed",
		statements, certified, variants, len(misses))
}

// wordAt returns word n of sql as recase.Numbered numbers them.
func wordAt(sql, dialect string, n int) string {
	var b strings.Builder
	recase.Numbered(sql, dialect, func(k, _ int, c byte) byte {
		if k == n {
			b.WriteByte(c)
		}
		return c
	})
	return b.String()
}
