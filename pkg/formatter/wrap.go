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

package formatter

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// layoutStatement renders a statement and, in readable output with a line
// width, breaks the lines that are longer.
func layoutStatement(s ast.Statement, opts ast.FormatOptions) string {
	text := formatStatement(s, opts)
	if opts.LineWidth <= 0 || !opts.NewlinePerClause || !wrappable(s) {
		return text
	}
	return wrapLines(text, opts)
}

// wrappable reports whether the text of s may get other line breaks. Text the
// parser keeps as written (procedure and trigger bodies, inline data) may not.
func wrappable(s ast.Statement) bool {
	switch v := s.(type) {
	case *ast.InsertStatement:
		return insertExtras(v).InlineData == ""
	case *ast.SelectStatement, *ast.SetOperation, *ast.UpdateStatement, *ast.DeleteStatement,
		*ast.MergeStatement, *ast.CreateTableStatement, *ast.CreateIndexStatement,
		*ast.CreateViewStatement, *ast.CreateMaterializedViewStatement, *ast.AlterStatement,
		*ast.AlterTableStatement: //nolint:staticcheck // AlterTableStatement kept for backward compatibility
		return true
	case *ast.ExplainStatement:
		return v != nil && v.Statement != nil && wrappable(v.Statement)
	default:
		return false
	}
}

// lineBreak is a space of a rendered statement that may become a line break:
// the one after a comma, or the one before AND or OR.
type lineBreak struct {
	at      int // byte offset of the space
	depth   int // number of open parentheses and brackets
	logical bool
}

type lineWrapper struct {
	text   string
	limit  int
	unit   string
	breaks []lineBreak
	out    strings.Builder
	col    int // width of the line being written
}

// wrapLines replaces spaces between tokens with line breaks where a line of
// text is wider than opts.LineWidth. The tokens stay the same. A line with no
// comma, AND or OR to break at stays long.
func wrapLines(text string, opts ast.FormatOptions) string {
	if !hasLongLine(text, opts.LineWidth) {
		return text
	}
	tokens, err := tokenizeRendered(text, opts.Dialect, opts.HostSyntax)
	if err != nil {
		return text
	}
	w := &lineWrapper{text: text, limit: opts.LineWidth, breaks: lineBreaks(text, tokens)}
	unit := " "
	if opts.IndentStyle == ast.IndentTabs {
		unit = "\t"
	}
	w.unit = strings.Repeat(unit, max(opts.IndentWidth, 1))

	start, tok := 0, 0
	for i := 0; i <= len(text); i++ {
		for tok < len(tokens) && tokens[tok].end <= i {
			tok++
		}
		switch {
		case i == len(text):
			// Leave room for the ";" that may follow the statement.
			reserve := 1
			if strings.HasSuffix(text, ";") {
				reserve = 0
			}
			w.line(start, i, reserve)
		case text[i] == '\n' && (tok == len(tokens) || tokens[tok].start > i):
			w.line(start, i, 0)
			w.out.WriteByte('\n')
			start = i + 1
		}
	}
	return w.out.String()
}

func hasLongLine(text string, limit int) bool {
	for line := range strings.Lines(text) {
		if utf8.RuneCountInString(line) >= limit {
			return true // or exactly at the limit, before a "\n" or ";"
		}
	}
	return false
}

// lineBreaks finds the spaces of text that may become line breaks.
func lineBreaks(text string, tokens []renderedToken) []lineBreak {
	var out []lineBreak
	var between []int // depths of the BETWEENs whose AND is still to come
	depth := 0
	word := func(i int) string {
		if i < 0 || i >= len(tokens) {
			return ""
		}
		return text[tokens[i].start:tokens[i].end]
	}
	for i, tok := range tokens {
		switch s := word(i); {
		case s == "(" || s == "[" || s == "{":
			depth++
		case s == ")" || s == "]" || s == "}":
			depth--
			for len(between) > 0 && between[len(between)-1] > depth {
				between = between[:len(between)-1]
			}
		case s == ",":
			// "go" alone on a line would be a T-SQL batch separator.
			if i+1 < len(tokens) && tokens[i+1].start == tok.end+1 && text[tok.end] == ' ' &&
				!strings.EqualFold(word(i+1), "go") {
				out = append(out, lineBreak{at: tok.end, depth: depth})
			}
		case strings.EqualFold(s, "between"):
			between = append(between, depth)
		case strings.EqualFold(s, "and") || strings.EqualFold(s, "or"):
			if strings.EqualFold(s, "and") && len(between) > 0 && between[len(between)-1] == depth {
				between = between[:len(between)-1]
				continue
			}
			// CREATE OR REPLACE, INSERT OR IGNORE, UPDATE OR FAIL
			switch prev := word(i - 1); {
			case strings.EqualFold(prev, "create"), strings.EqualFold(prev, "insert"), strings.EqualFold(prev, "update"):
				continue
			}
			if i > 0 && tokens[i-1].end == tok.start-1 && text[tok.start-1] == ' ' {
				out = append(out, lineBreak{at: tok.start - 1, depth: depth, logical: true})
			}
		}
	}
	return out
}

// line writes the line text[start:end].
func (w *lineWrapper) line(start, end, reserve int) {
	line := w.text[start:end]
	if strings.Contains(line, "\n") {
		// A string or quoted name holds a line break: keep the line.
		w.out.WriteString(line)
		return
	}
	indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
	w.col = len(indent)
	w.out.WriteString(indent)
	w.piece(start+len(indent), end, indent, reserve)
}

// piece writes text[start:end] at the current column, broken at its outermost
// breaks if it does not fit. Commas fill the line; every AND and OR starts one.
func (w *lineWrapper) piece(start, end int, indent string, reserve int) {
	if w.col+w.width(start, end)+reserve <= w.limit {
		w.write(start, end)
		return
	}
	breaks := w.outermost(start, end)
	if len(breaks) == 0 {
		w.write(start, end)
		return
	}
	indent += w.unit
	for i := range len(breaks) + 1 {
		stop, room := end, reserve
		if i < len(breaks) {
			stop, room = breaks[i].at, 0
		}
		if i > 0 {
			if !breaks[0].logical && w.col+1+w.width(start, stop)+room <= w.limit {
				w.out.WriteByte(' ')
				w.col++
			} else {
				w.out.WriteByte('\n')
				w.out.WriteString(indent)
				w.col = len(indent)
			}
		}
		w.piece(start, stop, indent, room)
		start = stop + 1
	}
}

// outermost returns the breaks inside text[start:end] with the fewest open
// parentheses: the commas, or the ANDs and ORs when there is no comma.
func (w *lineWrapper) outermost(start, end int) []lineBreak {
	at := func(b lineBreak, offset int) int { return cmp.Compare(b.at, offset) }
	lo, _ := slices.BinarySearchFunc(w.breaks, start, at)
	hi, _ := slices.BinarySearchFunc(w.breaks, end, at)
	var out []lineBreak
	for _, b := range w.breaks[lo:hi] {
		switch {
		case len(out) == 0 || b.depth < out[0].depth || (b.depth == out[0].depth && out[0].logical && !b.logical):
			out = append(out[:0], b)
		case b.depth == out[0].depth && b.logical == out[0].logical:
			out = append(out, b)
		}
	}
	return out
}

func (w *lineWrapper) width(start, end int) int {
	return utf8.RuneCountInString(w.text[start:end])
}

func (w *lineWrapper) write(start, end int) {
	w.out.WriteString(w.text[start:end])
	w.col += w.width(start, end)
}
