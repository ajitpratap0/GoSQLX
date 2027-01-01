// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"sort"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// This file holds the two places where the formatter writes source text back
// instead of its own rendering (#1049):
//
//   - a statement the parser keeps as written (UtilityStatement: procedure,
//     function, trigger and PL/SQL bodies) is laid out over its source lines
//     in readable output, with or without comments inside it;
//   - a statement that holds a MySQL/MariaDB executable comment is written
//     exactly as in the source.

// isMySQLFamilyDialect reports whether dialect names MySQL or MariaDB,
// aliases included: the dialects whose servers run executable comments.
func isMySQLFamilyDialect(dialect string) bool {
	if dialect == "" {
		return false
	}
	d := keywords.SQLDialect(dialect)
	if d != keywords.DialectMySQL && d != keywords.DialectMariaDB {
		var err error
		if d, err = keywords.ResolveDialect(dialect); err != nil {
			return false
		}
	}
	return d == keywords.DialectMySQL || d == keywords.DialectMariaDB
}

// sourceText maps token and comment positions to byte offsets of the text they
// were read from.
type sourceText struct {
	text      string
	lineStart []int
}

func newSourceText(text string) *sourceText {
	ls := make([]int, 1, 1+strings.Count(text, "\n"))
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			ls = append(ls, i+1)
		}
	}
	return &sourceText{text: text, lineStart: ls}
}

// offset returns the byte offset of loc, or -1 when it is outside the text.
func (s *sourceText) offset(loc models.Location) int {
	if loc.Line < 1 || loc.Line > len(s.lineStart) || loc.Column < 1 {
		return -1
	}
	off := s.lineStart[loc.Line-1] + loc.Column - 1
	if off > len(s.text) {
		return -1
	}
	return off
}

// execSpan is the source range of a statement that holds an executable
// comment, written back as text instead of the rendered statement. For a
// statement with tokens it runs from its first token, or an executable
// comment in front of it, to its last token, the executable comment after
// it, or the last comment between those and its ';', without the ';'. For a
// statement that is only executable comments and a ';' it runs from the
// first of them to the ';', included.
type execSpan struct {
	start, end models.Location
	text       string
	// endsInLine is set when the span ends with a line comment (-- or #):
	// text then ends with a line break, so a ';' written after it is not
	// commented out.
	endsInLine bool
}

// contains reports whether loc lies inside the span.
func (sp *execSpan) contains(loc models.Location) bool {
	return sp != nil && !before(loc, sp.start) && before(loc, sp.end)
}

// executableSpans returns, per item, the span to write verbatim for the items
// that hold an executable comment (nil entries for the others), or nil when
// there are none or the source is not known. An executable comment belongs
// to the statement it runs together with: the one it is inside, in front of
// or (as the last statement's unterminated tail) after.
//
// Only MySQL and MariaDB run executable comments; in every other dialect
// "/*! ... */" is an ordinary comment and keeps the usual placement rules, so
// executableSpans returns nil for them.
func executableSpans(items []item, tokens []models.TokenWithSpan, comments []models.Comment, source, dialect string, host models.HostSyntax) []*execSpan {
	if source == "" || len(items) == 0 || !isMySQLFamilyDialect(dialect) {
		return nil
	}
	var spans []*execSpan
	var src *sourceText
	for _, c := range comments {
		if !isExecutable(c.Text) {
			continue
		}
		idx, role := locateComment(items, c)
		switch role {
		case roleInner, roleLeading:
		case roleTrailing, roleTail:
			switch {
			case items[idx].unterminated(tokens, c, idx, len(items)):
			case role == roleTrailing && idx+1 < len(items):
				// After a ';', on its line: it runs together with the next
				// statement.
				idx++
			default:
				continue // a statement of its own at the end; written as a comment
			}
		}
		it := items[idx]
		if it.batch || it.execute {
			continue
		}
		if src == nil {
			src = newSourceText(source)
			spans = make([]*execSpan, len(items))
		}
		if spans[idx] == nil {
			sp := &execSpan{start: it.start, end: it.end}
			if !it.empty {
				if it.first < 0 || it.last < it.first || it.last >= len(tokens) {
					continue
				}
				sp.start, sp.end = tokens[it.first].Start, tokens[it.last].End
			}
			spans[idx] = sp
		}
		sp := spans[idx]
		if before(c.Start, sp.start) {
			sp.start = c.Start
		}
		if !it.empty && before(sp.end, c.End) {
			sp.end = c.End
		}
	}
	if spans == nil {
		return nil
	}
	// A comment between the end of a span and its statement's ';' is written
	// with the span, where it is: the text between the last token and the
	// ';' holds only comments and blanks, so the source keeps them in place.
	for _, c := range comments {
		idx, role := locateComment(items, c)
		if role != roleInner || idx >= len(spans) || spans[idx] == nil || items[idx].empty {
			continue
		}
		if sp := spans[idx]; before(sp.end, c.End) && !before(c.Start, sp.end) {
			sp.end = c.End
			sp.endsInLine = isLineText(c.Text)
		}
	}
	for idx, sp := range spans {
		if sp == nil {
			continue
		}
		from, to := src.offset(sp.start), src.offset(sp.end)
		if from < 0 || to < from {
			spans[idx] = nil // positions that do not fit the text: format as before
			continue
		}
		sp.text = source[from:to]
		if sp.endsInLine && !strings.HasSuffix(sp.text, "\n") {
			sp.text += "\n"
		}
	}
	// Every executable comment of a span must be in it at its place. Only the
	// span of the comment's own item or the next one can hold it (see
	// spanHolding), so this is linear in the comments.
	for _, c := range comments {
		if !isExecutable(c.Text) {
			continue
		}
		if k := spanIndex(spans, items, c); k >= 0 {
			if off := src.offset(c.Start); off < 0 || !strings.HasPrefix(source[off:], c.Text) {
				spans[k] = nil
			}
		}
	}
	for _, sp := range spans {
		if sp != nil {
			return spans
		}
	}
	return nil
}

// spanHolding returns the span that contains comment c, or nil. A span grows
// back only over the comments in front of its own statement, so only the
// item c is located at and the next one can hold it.
func spanHolding(spans []*execSpan, items []item, c models.Comment) *execSpan {
	if k := spanIndex(spans, items, c); k >= 0 {
		return spans[k]
	}
	return nil
}

// spanIndex returns the index of the span that contains comment c, or -1.
func spanIndex(spans []*execSpan, items []item, c models.Comment) int {
	if spans == nil {
		return -1
	}
	idx, _ := locateComment(items, c)
	for k := idx; k <= idx+1 && k < len(spans); k++ {
		if spans[k].contains(c.Start) {
			return k
		}
	}
	return -1
}

// spanStatement returns the text written for a non-empty item kept as its
// source span: the span, with the ';' the rendering ended with when the
// rendered statements carry their own terminator.
func spanStatement(sp *execSpan, rendered string) string {
	if strings.HasSuffix(strings.TrimRight(rendered, " \t\r\n"), ";") && !strings.HasSuffix(sp.text, ";") {
		return sp.text + ";"
	}
	return sp.text
}

// hasVerbatim reports whether marks flags any of n statements.
func hasVerbatim(marks []bool, n int) bool {
	if len(marks) != n {
		return false
	}
	for _, m := range marks {
		if m {
			return true
		}
	}
	return false
}

// verbatimLines returns stmts with every statement marked in layout.Verbatim
// written at its source line layout (see verbatimLayout). items are the
// source items of stmts; statements that cannot be matched to them keep
// their rendering.
func verbatimLines(stmts []string, items []item, tokens []models.TokenWithSpan, layout CommentLayout) []string {
	var out []string
	si := 0
	for _, it := range items {
		if it.empty {
			continue
		}
		if si >= len(stmts) {
			return stmts
		}
		if layout.Verbatim[si] && !sourceOnOneLine(it, tokens) {
			if text, ok := verbatimLayout(stmts[si], it, tokens, nil, layout.Dialect, layout.HostSyntax); ok && text != stmts[si] {
				if out == nil {
					out = append([]string(nil), stmts...)
				}
				out[si] = text
			}
		}
		si++
	}
	if out == nil {
		return stmts
	}
	return out
}

// statementItems returns one item per statement of tree from the parser's
// source positions, or nil when the tree does not carry them.
func statementItems(tree *ast.AST, tokens []models.TokenWithSpan) []item {
	if tree == nil || len(tokens) == 0 || len(tree.StatementStarts) != len(tree.Statements) || len(tree.StatementEnds) != len(tree.Statements) {
		return nil
	}
	items := make([]item, len(tree.Statements))
	for i := range tree.Statements {
		start, end := tree.StatementStarts[i], tree.StatementEnds[i]
		first := sort.Search(len(tokens), func(k int) bool { return !before(tokens[k].Start, start) })
		last := sort.Search(len(tokens), func(k int) bool { return !before(tokens[k].Start, end) }) - 1
		items[i] = item{first: first, last: last, term: -1, start: start, end: end}
	}
	return items
}

// layoutVerbatimStatement writes part, the rendering of statement i of tree,
// at its source line layout when the statement is kept as written
// (UtilityStatement) and can be matched to its tokens; otherwise it returns
// part unchanged.
func layoutVerbatimStatement(tree *ast.AST, items []item, i int, part string, tokens []models.TokenWithSpan, dialect string, host models.HostSyntax) string {
	if i >= len(items) {
		return part
	}
	if _, ok := tree.Statements[i].(*ast.UtilityStatement); !ok {
		return part
	}
	if sourceOnOneLine(items[i], tokens) {
		return part
	}
	if text, ok := verbatimLayout(part, items[i], tokens, nil, dialect, host); ok {
		return text
	}
	return part
}

// sourceOnOneLine reports whether each source token of it starts on the line
// the previous one ends on. Without comments, verbatimLayout then keeps every
// gap of the rendering, so it returns the rendering itself (or fails, and the
// caller keeps the rendering): there is no line layout to restore, and the
// rendering need not be tokenized to find that out.
func sourceOnOneLine(it item, tokens []models.TokenWithSpan) bool {
	if it.empty || it.first < 0 || it.last < it.first || it.last >= len(tokens) {
		return false
	}
	for k := it.first + 1; k <= it.last; k++ {
		if tokens[k].Start.Line != tokens[k-1].End.Line {
			return false
		}
	}
	return true
}

// hasUtilityStatement reports whether tree has a statement kept as written.
func hasUtilityStatement(tree *ast.AST) bool {
	for _, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.UtilityStatement); ok {
			return true
		}
	}
	return false
}
