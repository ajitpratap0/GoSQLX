// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"fmt"
	"iter"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Fold only ASCII and line endings. This keeps byte indices stable for
// non-ASCII SQL, and accepts CRLF normalized by SQL comment rendering.
func fold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// references decodes marker indices in a single pass. A token or lint
// message can contain any subset of the file's stand-ins. For whole SQL
// output, locate also checks order, completeness and generated prefixes.
func (t *Template) references(out string) iter.Seq2[int, span] {
	return func(yield func(int, span) bool) {
		if len(t.parts) == 0 {
			return
		}
		flat := fold(out)
		width := len(strconv.Itoa(len(t.parts) - 1))
		raw, idx := 0, 0
		advance := func(to int) int {
			for idx < to {
				if out[raw] != '\n' && out[raw] != '\r' {
					idx++
				}
				raw++
			}
			return raw
		}
		for {
			n := strings.Index(flat[idx:], t.marker)
			if n < 0 {
				return
			}
			index := idx + n + len(t.marker)
			i, err := strconv.Atoi(flat[index:min(index+width, len(flat))])
			if err != nil || i < 0 || i >= len(t.parts) {
				yield(-1, span{})
				return
			}
			v := fold(t.masks[i].value)
			start := idx + n - strings.Index(v, t.marker)
			if start < idx || !strings.HasPrefix(flat[start:], v) {
				yield(-1, span{})
				return
			}
			a := advance(start)
			for out[a] == '\n' || out[a] == '\r' {
				a++
			}
			if !yield(i, span{a, advance(start + len(v))}) {
				return
			}
		}
	}
}

func (t *Template) locate(out string) ([]span, error) {
	found := make([]span, 0, len(t.parts))
	for i, r := range t.references(out) {
		if i != len(found) {
			return nil, fmt.Errorf("changed, missing, repeated or reordered Jinja construct %d", len(found)+1)
		}
		m, a := t.masks[i], r.start
		if t.parts[i].role == query {
			j := a
			for j > 0 && space(out[j-1]) {
				j--
			}
			if j == a || j < 6 || !strings.EqualFold(out[j-6:j], "select") || j > 6 && nameByte(out[j-7]) {
				return nil, fmt.Errorf("missing SELECT for Jinja query %d", i+1)
			}
			a = j - 6
		}
		if prefix := strings.TrimSuffix(m.prefix, "SELECT "); prefix != "" {
			for a > 0 && space(out[a-1]) {
				a--
			}
			j := a
			want := fold(prefix)
			for n := len(want); j > 0 && n > 0; {
				j--
				if out[j] != '\n' && out[j] != '\r' {
					n--
				}
			}
			if fold(out[j:a]) != want {
				return nil, fmt.Errorf("missing multiline Jinja prefix %d", i+1)
			}
			a = j
		}
		if i > 0 && a < found[i-1].end {
			return nil, fmt.Errorf("overlapping Jinja construct %d", i+1)
		}
		found = append(found, span{a, r.end})
	}
	if len(found) != len(t.parts) {
		return nil, fmt.Errorf("missing Jinja construct %d", len(found)+1)
	}
	return found, nil
}

// neighbors tracks the two significant SQL tokens bracketing each tag.
// Comments, optional keywords and statement terminators are transparent.
func neighbors(sql string, spans []span) [][2]string {
	result := make([][2]string, len(spans))
	left, right := 0, 0
	prev := ""
	for i := 0; i < len(sql); {
		if space(sql[i]) || sql[i] == ';' {
			i++
			continue
		}
		if end := skipComment(sql, i); end > i {
			i = end
			continue
		}
		start := i
		if delim := delimiter(sql, i); delim != "" {
			i += len(delim)
			for i < len(sql) {
				if strings.HasPrefix(sql[i:], delim) {
					i += len(delim)
					if len(delim) > 1 || !strings.HasPrefix(sql[i:], delim) {
						break
					}
					i++
				} else {
					i++
				}
			}
		} else if nameByte(sql[i]) {
			i += len(prefixWord(sql[i:]))
		} else {
			i++
			if i < len(sql) {
				switch sql[start : i+1] {
				case "<=", ">=", "!=", "<>", "||", "::", "->", "=>", "&&", ":=":
					i++
				}
			}
		}
		tok := sql[start:i]
		if strings.EqualFold(tok, "AS") || strings.EqualFold(tok, "INNER") || strings.EqualFold(tok, "OUTER") {
			continue
		}
		for left < len(spans) && spans[left].start < i {
			result[left][0] = prev
			left++
		}
		for right < len(spans) && spans[right].end <= start {
			result[right][1] = tok
			right++
		}
		prev = tok
	}
	for ; left < len(spans); left++ {
		result[left][0] = prev
	}
	return result
}

// Restore refuses to write a template if the SQL consumer lost a construct,
// duplicated it, changed its order or moved a tag across a SQL token.
func (t *Template) Restore(out string) (string, error) {
	if len(t.parts) == 0 {
		return out, nil
	}
	spans, err := t.locate(out)
	if err != nil {
		return "", err
	}
	before := make([]span, len(t.masks))
	for i, m := range t.masks {
		before[i] = m.span
	}
	src, dst := neighbors(t.sql, before), neighbors(out, spans)
	out, spans = t.dropInserted(out, before, spans)
	if out, err = t.keepQuotes(out, spans); err != nil {
		return "", err
	}
	var b strings.Builder
	cursor := 0
	for i, p := range t.parts {
		a, z := spans[i].start, spans[i].end
		if p.role == name && p.start > 0 && t.src[p.start-1] == '[' && (a == 0 || out[a-1] != '[') {
			return "", fmt.Errorf("brackets around Jinja construct %d changed", i+1)
		}
		if p.role == comment {
			if !strings.EqualFold(src[i][0], dst[i][0]) || !strings.EqualFold(src[i][1], dst[i][1]) {
				return "", fmt.Errorf("tokens around Jinja tag %d changed", i+1)
			}
			if p.start > 0 && p.end < len(t.src) && nameByte(t.src[p.start-1]) && nameByte(t.src[p.end]) {
				a, z = glue(out, cursor, a, z, t.src, p.span)
				nextName := i+1 < len(spans) && spans[i+1].start == z && t.parts[i+1].role == name
				if a == 0 || z == len(out) || !nameByte(out[a-1]) || (!nameByte(out[z]) && !nextName) {
					return "", fmt.Errorf("tag %d (Jinja) detached from name", i+1)
				}
			}
		}
		b.WriteString(out[cursor:a])
		b.WriteString(t.src[p.start:p.end])
		cursor = z
	}
	b.WriteString(out[cursor:])
	return b.String(), nil
}

// dropInserted removes the optional keywords that a formatter wrote next to a
// construct. What the construct stands for is unknown: AS in "a AS {{ x }}" is
// wrong when x is ", b", and INNER in "{{ x }} INNER JOIN" when x is "left".
func (t *Template) dropInserted(out string, before, after []span) (string, []span) {
	var b strings.Builder
	moved := make([]span, len(after))
	cursor, removed := 0, 0
	cut := func(s span) {
		if s.start < cursor || s.start == s.end {
			return
		}
		end := s.end
		for end < len(out) && space(out[end]) {
			end++
		}
		b.WriteString(out[cursor:s.start])
		removed += end - s.start
		cursor = end
	}
	for i := range after {
		if t.parts[i].role != text {
			if s := optionalBefore(out, after, i); s.end > s.start && optionalBefore(t.sql, before, i) == (span{}) {
				cut(s)
			}
		}
		moved[i] = span{after[i].start - removed, after[i].end - removed}
		if t.parts[i].role != text {
			if s := optionalAfter(out, after, i); s.end > s.start && optionalAfter(t.sql, before, i) == (span{}) {
				cut(s)
			}
		}
	}
	b.WriteString(out[cursor:])
	return b.String(), moved
}

// keepQuotes puts back the double quotes of a string that a formatter wrote
// in single quotes (MySQL, BigQuery): the text of a construct in it can hold
// a single quote.
func (t *Template) keepQuotes(out string, spans []span) (string, error) {
	var b []byte
	for i, p := range t.parts {
		if !p.double {
			continue
		}
		open := strings.LastIndexAny(out[:spans[i].start], `'"`)
		end := strings.IndexAny(out[spans[i].end:], `'"`) + spans[i].end
		if open < 0 || end < spans[i].end || out[open] != '\'' {
			continue
		}
		if out[end] != '\'' || open > 0 && (out[open-1] == '\\' || out[open-1] == '\'') ||
			out[end-1] == '\\' || end+1 < len(out) && out[end+1] == '\'' {
			return "", fmt.Errorf("quotes around Jinja construct %d changed", i+1)
		}
		if b == nil {
			b = []byte(out)
		}
		b[open], b[end] = '"', '"'
	}
	if b == nil {
		return out, nil
	}
	return string(b), nil
}

func optional(word string) bool {
	return strings.EqualFold(word, "AS") || strings.EqualFold(word, "INNER")
}

// optionalBefore returns the optional keyword right before construct i.
func optionalBefore(sql string, spans []span, i int) span {
	end := spans[i].start
	for end > 0 && space(sql[end-1]) {
		end--
	}
	w := suffixWord(sql[:end])
	if !optional(w) {
		return span{}
	}
	return span{end - len(w), end}
}

// optionalAfter returns the optional keyword right after construct i.
func optionalAfter(sql string, spans []span, i int) span {
	start := spans[i].end
	for start < len(sql) && space(sql[start]) {
		start++
	}
	w := prefixWord(sql[start:])
	if !optional(w) {
		return span{}
	}
	return span{start, start + len(w)}
}

// glue removes whitespace around a tag inside an identifier. A formatter
// can read the second fragment as an alias and insert AS on either side.
func glue(out string, cursor, a, z int, src string, original span) (int, int) {
	for a > cursor && space(out[a-1]) {
		a--
	}
	for z < len(out) && space(out[z]) {
		z++
	}
	if a >= cursor+3 && space(out[a-3]) && strings.EqualFold(out[a-2:a], "AS") && !strings.EqualFold(suffixWord(src[:original.start]), "AS") {
		a -= 2
		for a > cursor && space(out[a-1]) {
			a--
		}
	}
	if z+2 < len(out) && space(out[z+2]) && strings.EqualFold(out[z:z+2], "AS") && !strings.EqualFold(prefixWord(src[original.end:]), "AS") {
		z += 2
		for z < len(out) && space(out[z]) {
			z++
		}
	}
	return a, z
}

func prefixWord(s string) string {
	i := 0
	for i < len(s) && nameByte(s[i]) {
		i++
	}
	return s[:i]
}
func suffixWord(s string) string {
	i := len(s)
	for i > 0 && nameByte(s[i-1]) {
		i--
	}
	return s[i:]
}

// RestoreValues substitutes stand-ins in a diagnostic or individual SQL
// token. These fragments need not contain all the constructs in the file.
func (t *Template) RestoreValues(s string) string {
	var b strings.Builder
	cursor := 0
	for i, r := range t.references(s) {
		if i < 0 {
			break
		}
		p := t.parts[i]
		b.WriteString(s[cursor:r.start])
		b.WriteString(t.src[p.start:p.end])
		cursor = r.end
	}
	if cursor == 0 {
		return s
	}
	b.WriteString(s[cursor:])
	return b.String()
}

// RestoreTokens runs before parsing, so identifiers and literals in the AST
// contain their source spelling. Drop synthetic multiline padding comments.
func (t *Template) RestoreTokens(tokens []models.TokenWithSpan, comments []models.Comment) []models.Comment {
	for i := range tokens {
		tok := &tokens[i].Token
		value := t.RestoreValues(tok.Value)
		if value == tok.Value {
			continue
		}
		tok.Value = value
		if tok.Word != nil {
			w := *tok.Word
			w.Value = t.RestoreValues(w.Value)
			tok.Word = &w
		}
	}
	kept := comments[:0]
	line, pos := 1, len(t.sql)-len(strings.TrimPrefix(t.sql, "\ufeff"))
	index := 0
	for _, c := range comments {
		for line < c.Start.Line {
			n := strings.IndexByte(t.sql[pos:], '\n')
			if n < 0 {
				break
			}
			pos += n + 1
			line++
		}
		at := pos + c.Start.Column - 1
		for index < len(t.masks) && t.masks[index].start < at {
			index++
		}
		if index < len(t.masks) && t.masks[index].start == at && strings.HasPrefix(t.masks[index].prefix, "/*") {
			continue
		}
		c.Text = t.RestoreValues(c.Text)
		kept = append(kept, c)
	}
	return kept
}

// Format delegates the SQL work to the caller's formatter.
func Format(src string, format func(string) (string, error)) (string, error) {
	t, err := Parse(src)
	if err != nil {
		return "", err
	}
	var out string
	err = t.Resolve(func(s string) error {
		var e error
		out, e = format(s)
		return e
	})
	if err != nil {
		return "", err
	}
	return t.Restore(out)
}
