// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package security

import (
	"slices"
	"strings"
	"testing"
)

// normalizeComments and normalizeCommentView render one interpretation's view,
// as commentViews does for each mode.
func normalizeComments(sql string, nested bool) (string, bool) {
	return normalizeCommentView(sql, nested, false, false, false, false, false)
}

func normalizeCommentView(sql string, nested, escapes, brackets, hash, mysqlDash, eOnly bool) (string, bool) {
	spans, hasNested := commentSpans(nil, sql, nested, escapes, brackets, hash, mysqlDash, eOnly)
	return renderCommentView(sql, spans), hasNested
}

// refCommentViews is the former implementation, kept as the reference: one
// full lexer pass and one string per enabled mode, deduplicated afterwards.
func refCommentViews(sql string) []string {
	if !strings.Contains(sql, "/*") && !strings.Contains(sql, "--") && !strings.Contains(sql, "#") {
		return nil
	}
	var enabled uint8
	if strings.Contains(sql, "\\") {
		enabled |= 1
	}
	if strings.Contains(sql, "[") {
		enabled |= 2
	}
	if strings.Contains(sql, "#") {
		enabled |= 4
	}
	if hasMySQLArithmeticDash(sql) {
		enabled |= 8
	}
	if strings.Contains(sql, "\\") && (strings.Contains(sql, "E'") || strings.Contains(sql, "e'")) {
		enabled |= 16
	}
	var views []string
	add := func(view string) {
		if view == sql {
			return
		}
		if slices.Contains(views, view) {
			return
		}
		views = append(views, view)
	}
	for mode := range uint8(32) {
		if mode & ^enabled != 0 {
			continue
		}
		var flat string
		var nested bool
		if mode == 0 {
			flat, nested = refNormalizeCommentView(sql, false, false, false, false, false, false)
		} else {
			flat, nested = refNormalizeCommentView(sql, false, mode&1 != 0, mode&2 != 0, mode&4 != 0, mode&8 != 0, mode&16 != 0)
		}
		add(flat)
		if nested {
			pg, _ := refNormalizeCommentView(sql, true, mode&1 != 0, mode&2 != 0, mode&4 != 0, mode&8 != 0, mode&16 != 0)
			add(pg)
		}
	}
	return views
}

func refNormalizeCommentView(sql string, nested, escapes, brackets, hash, mysqlDash, eOnly bool) (string, bool) {
	var out strings.Builder
	lex := sqlLexState{mysqlDash: mysqlDash, eOnly: eOnly}
	start := 0
	hasNested := false
	for i := 0; i < len(sql); i++ {
		if lex.code() && i+1 < len(sql) {
			if dashComment(sql, i, mysqlDash) || hash && sql[i] == '#' {
				if start == 0 {
					out.Grow(len(sql))
				}
				out.WriteString(sql[start:i])
				width := 2
				if sql[i] == '#' {
					width = 1
				}
				end := i + width
				for end < len(sql) && sql[end] != '\n' && sql[end] != '\r' {
					end++
				}
				refWriteBlank(&out, sql[i:end])
				start = end
				i = end - 1
				continue
			}
			if sql[i] == '/' && sql[i+1] == '*' {
				if start == 0 {
					out.Grow(len(sql))
				}
				out.WriteString(sql[start:i])
				body := i + 2
				executable := body < len(sql) && sql[body] == '!'
				if body+1 < len(sql) && (sql[body] == 'M' || sql[body] == 'm') && sql[body+1] == '!' {
					executable = true
					body++
				}
				if executable {
					body++
					for body < len(sql) && sql[body] >= '0' && sql[body] <= '9' {
						body++
					}
				}
				j, depth := i+2, 1
				for j+1 < len(sql) {
					if sql[j] == '*' && sql[j+1] == '/' {
						depth--
						if depth == 0 {
							break
						}
						j += 2
					} else if sql[j] == '/' && sql[j+1] == '*' {
						hasNested = true
						if nested {
							depth++
							j += 2
						} else {
							j++
						}
					} else {
						j++
					}
				}
				if depth != 0 {
					j = len(sql)
				}
				end := j
				if j < len(sql) {
					end = j + 2
				}
				if executable && depth == 0 {
					refWriteBlank(&out, sql[i:body])
					out.WriteString(sql[body:j])
					refWriteBlank(&out, sql[j:end])
				} else {
					refWriteBlank(&out, sql[i:end])
				}
				start = end
				i = end - 1
				continue
			}
		}
		lex.step(sql, i, escapes, nested, hash, brackets)
	}
	if start == 0 {
		return sql, hasNested
	}
	out.WriteString(sql[start:])
	return out.String(), hasNested
}

// largeInputBytes is the input size above which checkCommentViews samples modes.
const largeInputBytes = 4 << 10

// checkCommentViews compares the view set (in order) and every single-mode
// view with the reference, on sql and on its dollar-stripped form, which is
// what ScanSQL passes to commentViews.
func checkCommentViews(t *testing.T, sql string) int {
	t.Helper()
	views := 0
	for _, in := range []string{sql, refStripDollarQuotedStrings(sql)} {
		got, want := commentViews(in), refCommentViews(in)
		if !slices.Equal(got, want) {
			t.Fatalf("commentViews(%q)\n got %q\nwant %q", in, got, want)
		}
		views += len(want)
		// Large scripts (the 64 KiB corpus scripts) are swept with a coprime
		// stride: every mode is still covered across the corpus, but one
		// input no longer costs 64 full reference passes (the Windows runner
		// took ~9 minutes for the full sweep).
		step := uint8(1)
		if len(in) > largeInputBytes {
			step = 9
		}
		for mode := uint8(0); mode < 64; mode += step {
			nested, escapes, brackets := mode&32 != 0, mode&1 != 0, mode&2 != 0
			hash, mysqlDash, eOnly := mode&4 != 0, mode&8 != 0, mode&16 != 0
			got, gotNested := normalizeCommentView(in, nested, escapes, brackets, hash, mysqlDash, eOnly)
			want, wantNested := refNormalizeCommentView(in, nested, escapes, brackets, hash, mysqlDash, eOnly)
			if got != want || gotNested != wantNested {
				t.Fatalf("normalizeCommentView(%q, mode %06b) = %q, %v; want %q, %v", in, mode, got, gotNested, want, wantNested)
			}
		}
	}
	return views
}

func TestCommentViewsMatchReference(t *testing.T) {
	views := 0
	for _, sql := range lexEquivalenceCorpus(t) {
		views += checkCommentViews(t, sql)
	}
	if views == 0 {
		t.Fatal("corpus never produces a comment view; the comparison is vacuous")
	}
}

func FuzzCommentViewsEquivalence(f *testing.F) {
	for _, seed := range lexFragments {
		f.Add(seed)
	}
	for _, tt := range append(wpPCommentBypasses(), wpPRound2Bypasses()...) {
		f.Add(tt.sql)
	}
	f.Fuzz(func(t *testing.T, sql string) { checkCommentViews(t, sql) })
}
