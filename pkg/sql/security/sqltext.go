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
	"iter"
	"slices"
	"strings"
)

// sqlLexState tracks one dialect interpretation without decoding UTF-8. skip
// consumes the second byte of a doubled quote, escape, or comment delimiter.
type sqlLexState struct {
	quote byte
	line  bool
	depth int
	skip  bool
	// mysqlDash starts a -- comment only before whitespace, a control
	// character or the end of input, as MySQL does; 1--1 is arithmetic there.
	mysqlDash bool
	// eOnly applies backslash escapes only to E'...' strings, as PostgreSQL
	// does when standard_conforming_strings is on; eQuote marks such a string.
	eOnly  bool
	eQuote bool
}

// eStringPrefix reports whether the quote at s[i] is prefixed by a lone E/e.
func eStringPrefix(s string, i int) bool {
	return i > 0 && (s[i-1] == 'E' || s[i-1] == 'e') && (i < 2 || !identifierByte(s[i-2]))
}

// dashComment reports whether "--" at s[i] starts a line comment.
func dashComment(s string, i int, mysqlDash bool) bool {
	if s[i] != '-' || i+1 >= len(s) || s[i+1] != '-' {
		return false
	}
	return !mysqlDash || i+2 >= len(s) || s[i+2] <= ' '
}

// hasMySQLArithmeticDash reports whether some "--" is followed by a byte that
// MySQL would not treat as a comment start.
func hasMySQLArithmeticDash(s string) bool {
	for i := strings.Index(s, "--"); i >= 0; {
		if i+2 < len(s) && s[i+2] > ' ' {
			return true
		}
		next := strings.Index(s[i+1:], "--")
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}

func (l *sqlLexState) code() bool { return l.quote == 0 && !l.line && l.depth == 0 && !l.skip }

func (l *sqlLexState) step(s string, i int, escapes, nested, hash, brackets bool) {
	if l.skip {
		l.skip = false
		return
	}
	c := s[i]
	var next byte
	if i+1 < len(s) {
		next = s[i+1]
	}
	if l.line {
		if c == '\n' || c == '\r' {
			l.line = false
		}
		return
	}
	if l.depth > 0 {
		if c == '*' && next == '/' {
			l.depth--
			l.skip = true
		} else if nested && c == '/' && next == '*' {
			l.depth++
			l.skip = true
		}
		return
	}
	if l.quote != 0 {
		if (escapes || l.eQuote) && (l.quote == '\'' || l.quote == '"') && c == '\\' && i+1 < len(s) {
			l.skip = true
		} else if c == l.quote {
			if next == c {
				l.skip = true
			} else {
				l.quote = 0
			}
		}
		return
	}
	switch {
	case c == '\'' || c == '"' || c == '`':
		l.quote = c
		l.eQuote = l.eOnly && c == '\'' && eStringPrefix(s, i)
	case brackets && c == '[':
		l.quote = ']'
	case c == '-' && next == '-' && dashComment(s, i, l.mysqlDash), hash && c == '#':
		l.line = true
	case c == '/' && next == '*':
		l.depth = 1
		l.skip = true
	}
}

func identifierByte(c byte) bool {
	return c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_' || c == '$'
}

// dollarTagEnd implements $([A-Za-z_][A-Za-z0-9_]*)?$ without a regex.
func dollarTagEnd(s string, i int) int {
	j := i + 1
	if j == len(s) {
		return 0
	}
	if s[j] == '$' {
		return j + 1
	}
	if !tagLetter(s[j]) {
		return 0
	}
	for j++; j < len(s); j++ {
		if s[j] == '$' {
			return j + 1
		}
		if !tagLetter(s[j]) && !(s[j] >= '0' && s[j] <= '9') {
			return 0
		}
	}
	return 0
}

func tagLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// Dialect dimensions of a sqlLexState interpretation. The low five bits are
// the comment view modes; dimNested is used only by stripDollarQuotedStrings,
// because commentViews builds nested views from the hasNested result instead.
const (
	dimEscapes   uint8 = 1 << iota // backslash escapes in '...' and "..."
	dimBrackets                    // [bracketed] identifiers
	dimHash                        // # line comments
	dimMySQLDash                   // -- starts a comment only before whitespace
	dimEOnly                       // backslash escapes only in E'...'
	dimNested                      // nested /* */ block comments
)

// lexDimensions returns the dimensions in want that can change how sql is
// lexed. A dimension is enabled iff a byte sequence it reacts to occurs in sql:
// a backslash for escapes; E' or e' plus a backslash for E-string escapes; '['
// for brackets; '#' for hash comments; a "--" followed by a non-space byte for
// MySQL dashes; and a second "/*" for nesting, which is read only for a "/*"
// inside a block comment that an earlier "/*" opened.
func lexDimensions(sql string, want uint8) uint8 {
	var dims uint8
	if strings.IndexByte(sql, '\\') >= 0 {
		dims |= dimEscapes
		if strings.Contains(sql, "E'") || strings.Contains(sql, "e'") {
			dims |= dimEOnly
		}
	}
	if strings.IndexByte(sql, '[') >= 0 {
		dims |= dimBrackets
	}
	if strings.IndexByte(sql, '#') >= 0 {
		dims |= dimHash
	}
	if want&dimMySQLDash != 0 && hasMySQLArithmeticDash(sql) {
		dims |= dimMySQLDash
	}
	if want&dimNested != 0 {
		if i := strings.Index(sql, "/*"); i >= 0 && strings.Contains(sql[i+2:], "/*") {
			dims |= dimNested
		}
	}
	return dims & want
}

// lexModes yields, in ascending order, every combination of the enabled
// dimensions that lexes differently. Disabled dimensions stay clear: they give
// the same states as their absence. Escapes with E-string-only escapes is
// skipped because it lexes exactly as escapes alone (eQuote only widens
// escapes, which are already on), and that mode comes first.
func lexModes(enabled uint8) iter.Seq[uint8] {
	return func(yield func(uint8) bool) {
		for mode := uint8(0); mode < 1<<6; mode++ {
			if mode&^enabled != 0 || mode&(dimEscapes|dimEOnly) == dimEscapes|dimEOnly {
				continue
			}
			if !yield(mode) {
				return
			}
		}
	}
}

// lexSensitive marks the bytes that can change a sqlLexState, start a comment
// in commentSpans, or open a dollar quote. Any other byte leaves a
// state unchanged unless it has skip set.
var lexSensitive = func() (t [256]bool) {
	for _, c := range []byte("\n\r'\"`[]-#/*\\$") {
		t[c] = true
	}
	return t
}()

// commentViews adds interpretations for matching; it never replaces the raw view.
// Build the PostgreSQL nested view only when a nested opener occurred in a block.
func commentViews(sql string) []string {
	if !strings.Contains(sql, "/*") && !strings.Contains(sql, "--") && !strings.Contains(sql, "#") {
		return nil
	}
	// Interpret escapes, brackets and hash comments independently: any dialect
	// view may expose executable code. Omit modes that cannot change this input.
	enabled := lexDimensions(sql, dimEscapes|dimBrackets|dimHash|dimMySQLDash|dimEOnly)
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
	// Modes usually blank the same comments. Spans are compared before a view
	// is rendered, so a mode that repeats an earlier result builds no string.
	// Equal spans render equal text, so this only skips views add would drop.
	var spanBuf [32]commentSpan
	var seenBuf [8]spanRange
	arena, seen := spanBuf[:0], seenBuf[:0]
	emit := func(from int) {
		spans := arena[from:]
		for _, r := range seen {
			if slices.Equal(arena[r.from:r.to], spans) {
				arena = arena[:from]
				return
			}
		}
		seen = append(seen, spanRange{from, len(arena)})
		add(renderCommentView(sql, spans))
	}
	for mode := range lexModes(enabled) {
		escapes, brackets, hash := mode&dimEscapes != 0, mode&dimBrackets != 0, mode&dimHash != 0
		mysqlDash, eOnly := mode&dimMySQLDash != 0, mode&dimEOnly != 0
		from := len(arena)
		var nested bool
		arena, nested = commentSpans(arena, sql, false, escapes, brackets, hash, mysqlDash, eOnly)
		emit(from)
		if nested {
			from = len(arena)
			arena, _ = commentSpans(arena, sql, true, escapes, brackets, hash, mysqlDash, eOnly)
			emit(from)
		}
	}
	return views
}

// spanRange locates one mode's spans in the commentViews arena.
type spanRange struct{ from, to int }

// commentSpan is one comment blanked by a view: bytes [start, end) become
// blanks except [keepFrom, keepTo), the body of an executable comment.
type commentSpan struct{ start, keepFrom, keepTo, end int }

// blanks is a run of spaces that writeBlank copies from.
const blanks = "                                                                "

// writeBlank writes one space per byte of s, keeping line breaks, so that a
// blanked region occupies the same offsets and lines as the original.
func writeBlank(out *strings.Builder, s string) {
	for i := 0; i < len(s); {
		if c := s[i]; c == '\n' || c == '\r' {
			out.WriteByte(c)
			i++
			continue
		}
		j := i + 1
		for j < len(s) && s[j] != '\n' && s[j] != '\r' {
			j++
		}
		for n := j - i; n > 0; {
			k := min(n, len(blanks))
			out.WriteString(blanks[:k])
			n -= k
		}
		i = j
	}
}

// renderCommentView returns sql with spans blanked; with no spans it is sql.
func renderCommentView(sql string, spans []commentSpan) string {
	if len(spans) == 0 {
		return sql
	}
	var out strings.Builder
	out.Grow(len(sql))
	start := 0
	for _, sp := range spans {
		out.WriteString(sql[start:sp.start])
		writeBlank(&out, sql[sp.start:sp.keepFrom])
		out.WriteString(sql[sp.keepFrom:sp.keepTo])
		writeBlank(&out, sql[sp.keepTo:sp.end])
		start = sp.end
	}
	out.WriteString(sql[start:])
	return out.String()
}

// commentSpans appends to dst the comments one interpretation blanks, in
// order, and reports whether a block comment contained a nested opener.
func commentSpans(dst []commentSpan, sql string, nested, escapes, brackets, hash, mysqlDash, eOnly bool) ([]commentSpan, bool) {
	lex := sqlLexState{mysqlDash: mysqlDash, eOnly: eOnly}
	hasNested := false
	for i := 0; i < len(sql); i++ {
		// Other bytes neither start a comment nor change the state.
		if !lex.skip && !lexSensitive[sql[i]] {
			continue
		}
		if lex.code() && i+1 < len(sql) {
			if dashComment(sql, i, mysqlDash) || hash && sql[i] == '#' {
				width := 2
				if sql[i] == '#' {
					width = 1
				}
				end := i + width
				for end < len(sql) && sql[end] != '\n' && sql[end] != '\r' {
					end++
				}
				dst = append(dst, commentSpan{i, end, end, end})
				i = end - 1
				continue
			}
			if sql[i] == '/' && sql[i+1] == '*' {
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
							// Flat comments may close at the overlapping */ in /*/.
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
				// Every byte keeps its offset: the comment is blanked, except the
				// body of an executable comment, which stays in place.
				if executable && depth == 0 {
					dst = append(dst, commentSpan{i, body, j, end})
				} else {
					dst = append(dst, commentSpan{i, end, end, end})
				}
				i = end - 1
				continue
			}
		}
		// This interpretation only adds matches; the raw view is always retained.
		lex.step(sql, i, escapes, nested, hash, brackets)
	}
	return dst, hasNested
}
