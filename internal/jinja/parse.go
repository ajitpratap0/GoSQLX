// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package jinja shields template constructs while SQL tools work on a model.
// It does not evaluate the template.
package jinja

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	sqlerr "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

type role uint8

const (
	comment role = iota
	name
	query
	text
)

type span struct{ start, end int }
type part struct {
	span
	role role
	expr bool // can be reinterpreted if the surrounding SQL fails to parse
	// quoted is set inside a quoted name. The stand-in then needs its quotes:
	// a formatter drops those of a plain name.
	quoted bool
}

// Template keeps all source offsets in bytes. Only the stand-ins change during
// resolution, never the input from which they are restored.
type Template struct {
	src, marker string
	parts       []part
	blocks      []span
	masks       []mask
	sql         string
	plain       bool // a backslash is an ordinary character
}

type scanner struct {
	*Template
	stack   []frame
	atStart bool
	// unread is set when a tag inside a SQL comment or literal was not read as
	// a block tag. It can open or close a block for Jinja.
	unread bool
	err    error
}

type frame struct {
	tag             string
	index, branch   int
	opaque, atStart bool
	// hidden is set when an enclosing block is masked as a whole, so the
	// text of this one is not read as SQL.
	hidden bool
}

// patterns are compiled on first use: programs that never read a template do
// not pay for them at start-up (TestInitHeapBudget).
var patterns struct {
	once                            sync.Once
	loopCondition, loopEdge, endRaw *regexp.Regexp
}

func compilePatterns() {
	patterns.loopCondition = regexp.MustCompile(`\bloop\s*\.`)
	patterns.loopEdge = regexp.MustCompile(`\bloop\s*\.\s*(first|last)\b`)
	patterns.endRaw = regexp.MustCompile(`\{%[-+]?\s*endraw\s*[-+]?%\}`)
}

// Parse scans SQL and Jinja together. In particular, a quote inside a Jinja
// expression cannot close the enclosing SQL literal (or vice versa).
//
// A backslash in a literal escapes the character after it in some dialects
// only. Parse reads it as an escape unless that gives an error; Resolve tries
// the other reading when the SQL is not valid.
func Parse(src string) (*Template, error) {
	t, err := scanTemplate(src, false)
	if err != nil && escapedQuote(src) {
		if plain, e := scanTemplate(src, true); e == nil {
			return plain, nil
		}
	}
	return t, err
}

// escapedQuote reports whether the two readings of a backslash can differ.
func escapedQuote(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] == '\\' && (s[i] == '\'' || s[i] == '"' || s[i] == '`') {
			return true
		}
	}
	return false
}

func scanTemplate(src string, plain bool) (*Template, error) {
	t := &Template{src: src, sql: src, plain: plain}
	if !strings.Contains(src, "{") {
		return t, nil
	}
	patterns.once.Do(compilePatterns)
	scan := scanner{Template: t, atStart: true}
	var quote string
	bom := len(src) - len(strings.TrimPrefix(src, "\ufeff"))
	i := bom
	for i < len(src) {
		if opener(src[i:]) {
			end, body := construct(src, i)
			if end < 0 {
				return nil, t.fault(i, "unterminated Jinja "+src[i:i+2])
			}
			p := part{span: span{i, end}}
			switch {
			case quote != "":
				p.role = text
				scan.unread = scan.unread || src[i+1] == '%'
				p.quoted = quote == `"` || quote == "`"
			case src[i+1] == '{' && !patterns.loopEdge.MatchString(body):
				p.expr = true
				p.start -= len(suffixWord(src[max(bom, t.lastEnd()):p.start]))
				p.end += len(prefixWord(src[p.end:]))
				if n := len(t.parts); n > 0 && t.parts[n-1].expr && t.parts[n-1].end == p.start {
					p.start = t.parts[n-1].start
					t.parts = t.parts[:n-1]
				}
				if !scan.atStart || p.start < i || p.end > end {
					p.role = name
					scan.atStart = false
				}
				p.quoted = bracketed(src, p.span)
			case src[i+1] == '%':
				scan.tag(&p, body)
			}
			t.parts = append(t.parts, p)
			i = p.end
			continue
		}
		if quote != "" {
			switch {
			case strings.HasPrefix(src[i:], quote):
				i += len(quote)
				if len(quote) == 1 && strings.HasPrefix(src[i:], quote) {
					i++
				} else {
					quote = ""
				}
			case !plain && len(quote) == 1 && src[i] == '\\' && i+1 < len(src) && (src[i+1] == quote[0] || src[i+1] == '\\'):
				i += 2
			default:
				i++
			}
			continue
		}
		if n := len(scan.stack); n > 0 && scan.stack[n-1].masked() {
			// An opaque region can contain arbitrary text, even unbalanced SQL quotes.
			i++
			continue
		}
		if end := skipComment(src, i); end > i {
			scan.unread = scan.unread || strings.Contains(src[i:end], "{%")
			i = end
			continue
		}
		if !space(src[i]) {
			scan.atStart = src[i] == ';'
			var open int
			if open, quote = delimiter(src, i); open > 0 {
				i += open
				continue
			}
		}
		i++
	}
	if n := len(scan.stack); n > 0 {
		open := scan.stack[n-1]
		scan.fail(t.parts[open.index].start, open.tag, "end"+open.tag)
	}
	if scan.err != nil && !scan.unread {
		return nil, scan.err
	}
	if len(t.parts) > 0 {
		folded := fold(src)
		t.marker = "zj"
		for n := 0; strings.Contains(folded, t.marker); n++ {
			t.marker = "z" + strconv.Itoa(n) + "j"
		}
		t.build()
	}
	return t, nil
}

func (t *Template) fault(at int, message string) error {
	bom := len(t.src) - len(strings.TrimPrefix(t.src, "\ufeff"))
	loc := models.Location{
		Line:   1 + strings.Count(t.src[:at], "\n"),
		Column: at - bom - strings.LastIndexByte(t.src[bom:at], '\n'),
	}
	return sqlerr.NewError(sqlerr.ErrCodeInvalidSyntax, message, loc).WithContext(t.src, 2)
}

// fail records the first block tag that has no partner.
func (s *scanner) fail(at int, tag, partner string) {
	if s.err == nil {
		s.err = s.fault(at, "Jinja tag "+tag+" without "+partner)
	}
}

// masked reports whether the text at this point ends up inside a comment.
func (f *frame) masked() bool { return f.hidden || f.opaque || f.branch >= 0 }

// tag folds a region only after finding its matching end. Keeping the
// ordinary if/for spans in closing order gives Resolve the innermost first.
func (s *scanner) tag(p *part, body string) {
	tag := tagName(body)
	switch tag {
	case "raw":
		if match := patterns.endRaw.FindStringIndex(s.src[p.end:]); match != nil {
			p.end += match[1]
		}
		return
	case "macro", "call", "filter", "test", "data_test", "materialization", "set", "if", "for":
		if tag == "set" && strings.Contains(body, "=") {
			return
		}
		n := len(s.stack)
		s.stack = append(s.stack, frame{
			hidden: n > 0 && s.stack[n-1].masked(), tag: tag, index: len(s.parts), branch: -1, atStart: s.atStart,
			opaque: tag != "for" && (tag != "if" || patterns.loopCondition.MatchString(body)),
		})
		return
	}
	if len(s.stack) == 0 {
		// Not endset: {% set x | f(a=1) %} opens a block that reads as an
		// assignment here.
		switch tag {
		case "endif", "endfor", "endmacro", "endcall", "endfilter":
			s.fail(p.start, tag, tag[len("end"):])
		}
		return
	}
	top := &s.stack[len(s.stack)-1]
	if (tag == "else" || tag == "elif") && (top.tag == "if" || top.tag == "for") && !top.opaque && top.branch < 0 {
		top.branch = len(s.parts)
		top.atStart = s.atStart
	}
	if tag != "end"+top.tag {
		return
	}
	s.stack = s.stack[:len(s.stack)-1]
	first := top.index
	if !top.opaque {
		s.blocks = append(s.blocks, span{s.parts[first].start, p.end})
		if top.branch < 0 {
			return
		}
		first = top.branch
	}
	s.atStart = top.atStart
	p.start = s.parts[first].start
	s.parts = s.parts[:first]
}

func (t *Template) lastEnd() int {
	if len(t.parts) == 0 {
		return 0
	}
	return t.parts[len(t.parts)-1].end
}

func tagName(body string) string {
	body = strings.Trim(body, "-+ \t\r\n")
	i := 0
	for i < len(body) && nameByte(body[i]) {
		i++
	}
	return body[:i]
}

func opener(s string) bool {
	return len(s) >= 2 && s[0] == '{' && (s[1] == '{' || s[1] == '%' || s[1] == '#')
}

// construct returns the end offset and the unquoted code used to recognize
// block tags and loop references. Dictionary braces can abut the closing }}.
func construct(s string, start int) (int, string) {
	closer := s[start+1]
	if closer == '#' {
		if n := strings.Index(s[start+2:], "#}"); n >= 0 {
			return start + n + 4, ""
		}
		return -1, ""
	}
	if closer == '{' {
		closer = '}'
	}
	var code strings.Builder
	depth := 0
	for i := start + 2; i+1 < len(s); i++ {
		c := s[i]
		if c == closer && s[i+1] == '}' && depth == 0 {
			return i + 2, code.String()
		}
		switch c {
		case '\'', '"':
			code.WriteByte(' ')
			for i++; i < len(s); i++ {
				if s[i] == '\\' {
					i++
					continue
				}
				if s[i] == c {
					break
				}
			}
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		default:
			code.WriteByte(c)
		}
	}
	return -1, ""
}

func nameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$' || b >= 128
}

// bracketed reports whether s is a whole SQL Server name ([{{ x }}]) and not
// a subscript.
func bracketed(src string, s span) bool {
	if s.start == 0 || s.end >= len(src) || src[s.start-1] != '[' || src[s.end] != ']' {
		return false
	}
	return s.start == 1 || !nameByte(src[s.start-2]) && src[s.start-2] != ']' && src[s.start-2] != ')'
}

func space(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

// delimiter returns the length of the opening delimiter of the literal or
// quoted name at s[i:], and what closes it. The length is 0 when there is none.
func delimiter(s string, i int) (int, string) {
	switch s[i] {
	case '\'':
		if end := alternative(s, i); end != "" {
			return 2, end
		}
		return 1, "'"
	case '"', '`':
		return 1, s[i : i+1]
	case '$':
		if i > 0 && nameByte(s[i-1]) {
			return 0, ""
		}
		for j := i + 1; j < len(s); j++ {
			if s[j] == '$' {
				return j + 1 - i, s[i : j+1]
			}
			if !nameByte(s[j]) || j == i+1 && s[j] >= '0' && s[j] <= '9' {
				break
			}
		}
	}
	return 0, ""
}

// alternative returns what closes an Oracle q'[...]' literal whose quote is at
// s[i], or "" for another literal.
func alternative(s string, i int) string {
	if i == 0 || i+1 >= len(s) || s[i-1]|0x20 != 'q' || space(s[i+1]) || s[i+1] >= utf8.RuneSelf {
		return ""
	}
	before := i - 1
	if before > 0 && s[before-1]|0x20 == 'n' {
		before--
	}
	if before > 0 && nameByte(s[before-1]) {
		return ""
	}
	end := s[i+1 : i+2]
	if n := strings.Index("[({<", end); n >= 0 {
		end = "])}>"[n : n+1]
	}
	end += "'"
	if !strings.Contains(s[i+2:], end) {
		return ""
	}
	return end
}

// literalAt returns the end of the literal or quoted name at s[i:], or i when
// there is none, and its text. The text of a dollar-quoted or q'[...]' literal
// is written in plain quotes, so that it compares equal to its plain form.
func literalAt(s string, i int, escapes bool) (int, string) {
	open, end := delimiter(s, i)
	if open == 0 {
		return i, ""
	}
	j := i + open
	for j < len(s) {
		switch {
		case escapes && len(end) == 1 && s[j] == '\\' && j+1 < len(s):
			j += 2
		case !strings.HasPrefix(s[j:], end):
			j++
		case len(end) == 1 && strings.HasPrefix(s[j+1:], end):
			j += 2
		case len(end) == 1:
			return j + 1, s[i : j+1]
		default:
			return j + len(end), "'" + s[i+open:j] + "'"
		}
	}
	return len(s), s[i:]
}

func skipComment(s string, i int) int {
	if strings.HasPrefix(s[i:], "--") {
		if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
			return i + n
		}
		return len(s)
	}
	if strings.HasPrefix(s[i:], "/*") {
		// Only some dialects nest comments. When the nested reading finds no
		// end, the first */ ends the comment.
		first := len(s)
		if n := strings.Index(s[i+2:], "*/"); n >= 0 {
			first = i + 2 + n + 2
		}
		depth := 1
		for j := i + 2; j < len(s)-1; j++ {
			switch s[j : j+2] {
			case "/*":
				depth++
				j++
			case "*/":
				depth--
				if depth == 0 {
					return j + 2
				}
				j++
			}
		}
		return first
	}
	return i
}
