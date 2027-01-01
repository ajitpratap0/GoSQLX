// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"errors"
	"fmt"
	"iter"
	"slices"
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

type token struct {
	span
	text string
}

// sqlTokens yields the significant SQL tokens. Comments, optional keywords and
// statement terminators are left out.
// With escapes set, a backslash in a literal escapes the character after it.
// With brackets set, [name] is one token, as in SQL Server and SQLite.
func sqlTokens(sql string, escapes, brackets bool) iter.Seq[token] {
	return func(yield func(token) bool) {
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
			text := ""
			if end, literal := literalAt(sql, i, escapes); end > i {
				i, text = end, literal
			} else if n := bracketName(sql[i:]); brackets && n > 0 {
				i += n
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
			if text == "" {
				text = sql[start:i]
			}
			if strings.EqualFold(text, "AS") || strings.EqualFold(text, "INNER") || strings.EqualFold(text, "OUTER") {
				continue
			}
			if !yield(token{span{start, i}, text}) {
				return
			}
		}
	}
}

// neighbors returns the two SQL tokens around each construct.
func neighbors(sql string, spans []span, escapes, brackets bool) [][2]string {
	result := make([][2]string, len(spans))
	left, right := 0, 0
	prev := ""
	for tok := range sqlTokens(sql, escapes, brackets) {
		for left < len(spans) && spans[left].start < tok.end {
			result[left][0] = prev
			left++
		}
		for right < len(spans) && spans[right].end <= tok.start {
			result[right][1] = tok.text
			right++
		}
		prev = tok.text
	}
	for ; left < len(spans); left++ {
		result[left][0] = prev
	}
	return result
}

// keptPlace returns a function that reports whether construct i stands between
// the same tokens in t.sql and in out. What a backslash or a bracket means
// depends on the dialect, so any reading of them will do.
func (t *Template) keptPlace(out string, before, after []span) func(i int) bool {
	type sides struct{ src, dst [][2]string }
	read := func(escapes, brackets bool) sides {
		return sides{neighbors(t.sql, before, escapes, brackets), neighbors(out, after, escapes, brackets)}
	}
	readings := []sides{read(false, false)}
	if strings.Contains(t.sql, `\`) || strings.Contains(out, `\`) {
		readings = append(readings, read(true, false))
	}
	if strings.Contains(t.sql, "[") {
		readings = append(readings, read(false, true))
	}
	return func(i int) bool {
		for _, r := range readings {
			if sameToken(r.src[i][0], r.dst[i][0]) && sameToken(r.src[i][1], r.dst[i][1]) {
				return true
			}
		}
		return false
	}
}

// unquoted returns a token without its quotes, brackets and escapes.
func unquoted(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '`', '"', '\'', '\\', '[', ']':
			return -1
		}
		return r
	}, s)
}

// sameToken reports whether a formatter can have written b for a. It can drop
// the quotes of a name, or write a string in other quotes. It never turns a
// string in single quotes into a name.
func sameToken(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	if a == "" || b == "" || !quotable(a[0]) || !quotable(b[0]) {
		return false
	}
	if a[0] == '\'' && b[0] != '"' && b[0] != '\'' || b[0] == '\'' && a[0] != '"' && a[0] != '\'' {
		return false
	}
	return strings.EqualFold(unquoted(a), unquoted(b))
}

// quotable reports whether c can start a name or a quoted token.
func quotable(c byte) bool { return nameByte(c) || c == '[' || c == '`' || c == '"' || c == '\'' }

// bracketName returns the length of the [name] that s starts with, or 0.
func bracketName(s string) int {
	if s[0] != '[' {
		return 0
	}
	i := 1
	for i < len(s) && (nameByte(s[i]) || i > 1 && s[i] == ' ') {
		i++
	}
	if i == 1 || i == len(s) || s[i] != ']' {
		return 0
	}
	return i + 1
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
	kept := t.keptPlace(out, before, spans)
	out, spans = t.dropInserted(out, before, spans)
	if out, spans, err = t.keepLiterals(out, spans); err != nil {
		return "", err
	}
	var b strings.Builder
	cursor := 0
	for i, p := range t.parts {
		a, z := spans[i].start, spans[i].end
		if p.role == name && p.start > 0 && t.src[p.start-1] == '[' && (a == 0 || out[a-1] != '[') {
			return "", fmt.Errorf("brackets around Jinja construct %d changed", i+1)
		}
		if p.role == comment || p.role == query {
			if !kept(i) {
				return "", fmt.Errorf("tokens around Jinja tag %d changed", i+1)
			}
			if p.role == comment && p.start > 0 && p.end < len(t.src) && nameByte(t.src[p.start-1]) && nameByte(t.src[p.end]) {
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

// keepLiterals puts back the literals and quoted names that hold a construct
// as they were. Other quotes or escapes, as in 'x' for "x" or $$x$$, would be
// wrong when the construct stands for text with a quote or a backslash.
func (t *Template) keepLiterals(out string, spans []span) (string, []span, error) {
	held := slices.IndexFunc(t.parts, func(p part) bool { return p.role == text })
	if held < 0 || out == t.sql {
		return out, spans, nil
	}
	before := make([]span, len(t.masks))
	for i, m := range t.masks {
		before[i] = m.span
	}
	// What a backslash means depends on the dialect. One reading has to fit
	// every construct: a wrong one can find a literal that starts at the
	// closing quote of another. The first is the reading of Parse.
	for _, escapes := range [][2]bool{{!t.plain, !t.plain}, {!t.plain, t.plain}, {t.plain, t.plain}} {
		from, to := literals(t.sql, before, escapes[0]), literals(out, spans, escapes[1])
		var b strings.Builder
		cursor, fits := 0, true
		for i := held; i < len(t.parts) && fits; i++ {
			old, kept := to[i], from[i]
			if t.parts[i].role != text || old.end != 0 && old.end == cursor {
				continue
			}
			fits = kept.end > 0 && old.end > 0 && sameToken(kept.text, old.text) &&
				samePrefix(t.sql[:kept.start], out[:old.start])
			if fits {
				b.WriteString(out[cursor:old.start])
				b.WriteString(t.sql[kept.start:kept.end])
				cursor = old.end
			}
		}
		if fits {
			b.WriteString(out[cursor:])
			out = b.String()
			spans, err := t.locate(out)
			return out, spans, err
		}
	}
	return "", nil, errors.New("a literal around a Jinja construct changed")
}

type literal struct {
	span
	text string
}

// literals returns for each construct the literal or quoted name around it.
func literals(sql string, spans []span, escapes bool) []literal {
	result := make([]literal, len(spans))
	next := 0
	for i := 0; i < len(sql) && next < len(spans); {
		if end := skipComment(sql, i); end > i {
			i = end
			continue
		}
		end, text := literalAt(sql, i, escapes)
		if end == i {
			i++
			continue
		}
		for next < len(spans) && spans[next].start < i {
			next++
		}
		for next < len(spans) && spans[next].end <= end {
			result[next] = literal{span{i, end}, text}
			next++
		}
		i = end
	}
	return result
}

// samePrefix reports whether the literals after a and b have the same prefix,
// such as r or E. A longer word is a keyword that has no space after it.
func samePrefix(a, b string) bool {
	a, b = suffixWord(a), suffixWord(b)
	return strings.EqualFold(a, b) || len(a) > 2 && b == ""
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
	out, err := t.format(format)
	if err != nil && escapedQuote(src) {
		// The wrong reading of a backslash can still give valid SQL, whose
		// constructs then do not fit the literals of the result.
		if other, e := scanTemplate(src, !t.plain); e == nil {
			if again, e := other.format(format); e == nil {
				return again, nil
			}
		}
	}
	return out, err
}

func (t *Template) format(format func(string) (string, error)) (string, error) {
	var out string
	err := t.Resolve(func(s string) error {
		var e error
		out, e = format(s)
		return e
	})
	if err != nil {
		return "", err
	}
	return t.Restore(out)
}
