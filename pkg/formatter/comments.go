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
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/batch"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// ErrUnplaceableComment is returned by JoinWithComments for a comment that
// carries meaning to the database (an optimizer hint such as /*+ FULL(t) */ or
// a MySQL executable comment such as /*!40101 ... */) and cannot be put back
// where it was (see JoinWithComments for the positions that are kept). Writing such a comment elsewhere, or dropping it, would change
// what the statement does, so the caller must leave the input unformatted.
var ErrUnplaceableComment = errors.New("formatter: cannot preserve comment")

// CommentLayout describes how JoinWithComments separates statements.
type CommentLayout struct {
	// Dialect selects lexical rules for rendered keywords and batch boundaries.
	Dialect string
	// HostSyntax is the notation of the surrounding program that the source
	// was tokenized with besides Dialect (application parameters).
	HostSyntax models.HostSyntax
	// Terminator is written after every statement except the last. Use ";"
	// when the rendered statements carry no terminator, "" when they already
	// end with one.
	Terminator string
	// Gap separates one statement (and its trailing comments) from the next:
	// "\n\n", "\n" or " ". It is widened to a line break whenever a line
	// comment would otherwise swallow the following text.
	Gap string
	// Batches holds the source positions of the SQL Server GO separators the
	// parser recognized (ast.BatchSeparator.Pos), so that the comment layer
	// splits the source at exactly the parser's batch boundaries. When it is
	// nil, GO lines are recognized from the tokens.
	Batches []models.Location
	// Starts holds the source position of the first token of every statement
	// the parser produced, one per rendered statement and in the same order
	// (GO separators included), as StatementStarts returns them. When it is
	// set, the source is cut into statements at exactly these positions, so a
	// ';' inside a statement (a procedure or trigger body) does not split it
	// and statements without a ';' between them (T-SQL) are told apart. When
	// it is nil, statements are found by splitting the tokens at ';'.
	Starts []models.Location
	// Verbatim marks, per rendered statement, the statements the renderer
	// writes as their source tokens joined by single spaces (UtilityStatement:
	// procedure and function bodies, PL/SQL blocks, DECLARE, ...), as
	// VerbatimStatements returns them. Their inner comments, hints included,
	// are written back at the source line layout instead of being moved. nil
	// or a different length than the statements disables it.
	Verbatim []bool
	// Terminated marks, per rendered statement, the statements that end with
	// ";" even when they are the last one (Oracle PL/SQL units), as
	// TerminatedStatements returns them. The ";" is written after the last
	// statement when it is marked and its text does not end with one. nil or
	// a different length than the statements disables it.
	Terminated []bool
	// Unterminated marks, by index of the rendered statement, the
	// statements the source did not end with ";" although another statement
	// follows (ast.AST.IsUnterminated). Terminator is not written after them,
	// so the output keeps the source's statement separators.
	Unterminated ast.StatementMarks
	// VerbatimLines writes every Verbatim statement at its source line
	// layout (line breaks and indentation relative to its first line), also
	// one without comments inside it, when tokens are given. Verbatim
	// statements are opaque text, which the formatter never re-flows: typed
	// statements get the canonical layout, opaque text keeps its source one. Readable output
	// sets it. Without it such a statement keeps its one-line rendering
	// unless a comment inside it needs the source lines.
	VerbatimLines bool
	// Source is the text the tokens and comments were read from. When it is
	// set and Dialect is MySQL or MariaDB, a statement that holds a MySQL/MariaDB executable comment
	// (/*! ... */, /*!NNNNN ... */, /*M!NNNNN ... */) is written exactly as
	// in Source instead of its rendering: from its first token, or the
	// executable comment in front of it, to its last token or the executable
	// comment after it, followed by the usual terminator. The other
	// statements are formatted as usual. When it is empty such comments are
	// placed as described in JoinWithComments.
	Source string
}

// JoinWithComments joins already-rendered statements and puts the comments of
// the original text back.
//
// stmts holds the rendered text of every statement in source order, tokens the
// token stream of the source (EOF is ignored) and comments the comments the
// tokenizer captured from it. Statements are matched to the source at the
// parser's statement start positions (layout.Starts) when they are given, and
// otherwise by splitting tokens at ';'.
//
// Where a comment goes:
//
//   - A comment between two statements goes in front of the next statement,
//     except one that follows the previous statement on the same line, which
//     stays after it (SELECT 1; -- done).
//   - A comment inside a statement stays next to the token it was written
//     against: a line comment that ends a source line stays after the token
//     before it, any other comment goes in front of the token after it.
//     The rendered statement is matched to the source by the token and the
//     token that follows it, counted in order; when the renderer changed
//     that part of the statement so it cannot be matched (or the comment
//     follows the statement's last token), the comment goes in front of the
//     statement (after its last token for the latter, in source order).
//     A comment never leaves its statement.
//   - Statements the renderer keeps as written (layout.Verbatim, such as
//     procedure bodies) are written with the source line breaks, relative
//     indentation and every comment, hints and executable comments
//     included, at their place.
//   - A comment after the last statement stays after it.
//   - An optimizer hint (/*+ ... */) or MySQL executable comment (/*! ... */)
//     directly after a SELECT, INSERT, UPDATE, DELETE, MERGE or REPLACE keyword
//     (SELECT /*+ ... */, INSERT /*!40000 IGNORE */, also one inside a CTE,
//     subquery or union branch) stays there, provided the rendered statement
//     has the same number of that keyword and the hinted one can be told
//     apart from the others by its surrounding words when the renderer
//     writes them in another order.
//   - With layout.Source set, a statement that holds a MySQL/MariaDB
//     executable comment anywhere (/*!50001 ... */, /*! ... */, /*M! ... */)
//     is written exactly as in the source, from its first token or comment to
//     its last, and the other statements are formatted as usual. An
//     executable comment followed by ';' on its own is a statement of its own
//     and is kept verbatim with its ';'. This needs a MySQL or MariaDB
//     layout.Dialect; in other dialects /*! ... */ is an ordinary comment.
//   - Without layout.Source, an executable comment in front of a statement
//     stays in front of it, and one after the last token of a statement
//     (mysqldump's ") ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8 */;") stays
//     at its end, before the ';'. Both are written verbatim.
//   - A hint anywhere else, and (without layout.Source or outside MySQL and
//     MariaDB) an executable comment
//     anywhere else inside a statement, make the call fail with
//     ErrUnplaceableComment: the renderer lays the clauses out afresh and
//     there is no position left to put the comment back.
//
// When the statements cannot be matched to the source (stmts and the runs of
// tokens differ in number, or a run does not begin at its layout.Starts
// position) every comment is put in front of the first statement, under the
// same restriction on hints. A comment is never attached to a statement it
// was not written next to.
//
// No comment is ever dropped: the comments of the result are those of the
// input.
func JoinWithComments(stmts []string, tokens []models.TokenWithSpan, comments []models.Comment, layout CommentLayout) (string, error) {
	if len(comments) == 0 {
		if layout.VerbatimLines && len(tokens) > 0 && hasVerbatim(layout.Verbatim, len(stmts)) {
			items := splitItems(tokens, layout)
			if countStatements(items) == len(stmts) && batchesAgree(items, stmts, layout.Dialect) && startsAgree(items, layout.Starts) {
				stmts = verbatimLines(stmts, items, tokens, layout)
			}
		}
		return joinPlain(stmts, layout), nil
	}
	items := splitItems(tokens, layout)
	return joinWithCommentItems(stmts, tokens, comments, layout, items)
}

// countStatements returns the number of items that are statements.
func countStatements(items []item) int {
	n := 0
	for _, it := range items {
		if !it.empty {
			n++
		}
	}
	return n
}

func joinWithCommentItems(stmts []string, tokens []models.TokenWithSpan, comments []models.Comment, layout CommentLayout, items []item) (string, error) {
	if countStatements(items) != len(stmts) || len(stmts) == 0 || !batchesAgree(items, stmts, layout.Dialect) ||
		!startsAgree(items, layout.Starts) {
		return joinHoisted(stmts, comments, layout)
	}
	// Statements that hold an executable comment are written as in the
	// source; the comments inside those spans are part of that text.
	spans := executableSpans(items, tokens, comments, layout.Source, layout.Dialect, layout.HostSyntax)

	// Attach every comment to an item.
	type attach struct {
		leading  []string
		trailing []string
		hints    []placedHint
		// endExec holds executable comments written after the last token of
		// the statement, before its ';'.
		endExec  []string
		inner    []models.Comment // non-significant comments inside the statement
		verbatim bool             // text holds the statement with its comments
		text     string
	}
	att := make([]attach, len(items))
	stmtOf := make([]int, len(items)) // rendered statement of each non-empty item
	for i, si := 0, 0; i < len(items); i++ {
		stmtOf[i] = -1
		if !items[i].empty {
			stmtOf[i] = si
			si++
		}
	}
	if len(layout.Verbatim) == len(stmts) {
		verbIn := map[int][]models.Comment{}
		if layout.VerbatimLines {
			// Every verbatim statement keeps its source lines, also one
			// without comments.
			for idx := range items {
				if stmtOf[idx] >= 0 && layout.Verbatim[stmtOf[idx]] {
					verbIn[idx] = nil
				}
			}
		}
		for ci := range comments {
			c := comments[ci]
			c.Text = normalizeCommentText(c.Text)
			if idx, role := locateComment(items, c); role == roleInner && stmtOf[idx] >= 0 && layout.Verbatim[stmtOf[idx]] {
				verbIn[idx] = append(verbIn[idx], c)
			}
		}
		for idx, cs := range verbIn {
			if spans != nil && spans[idx] != nil {
				continue // written as in the source
			}
			if text, ok := verbatimLayout(stmts[stmtOf[idx]], items[idx], tokens, cs, layout.Dialect, layout.HostSyntax); ok {
				att[idx].verbatim, att[idx].text = true, text
			}
		}
	}
	occs := make([]map[string]*hintOccs, len(items)) // per item, built on demand
	var tail []string
	for ci := range comments {
		c := comments[ci]
		if spanHolding(spans, items, c) != nil {
			continue // part of a statement written as in the source
		}
		c.Text = normalizeCommentText(c.Text)
		sig := isSignificantComment(c.Text)
		idx, role := locateComment(items, c)
		if spans != nil && sig && isExecutable(c.Text) {
			// Not in a span: a statement of its own after the last ';'.
			// The comment is written as it is, where it is.
			if role == roleTail {
				tail = append(tail, c.Text)
				continue
			}
			if role == roleTrailing {
				att[idx].trailing = append(att[idx].trailing, c.Text)
				continue
			}
		}
		switch role {
		case roleLeading:
			// An executable comment in front of a statement, with no ';' of its
			// own, runs together with it. It stays in front of it, on its own
			// line, which is only whitespace to the server.
			att[idx].leading = append(att[idx].leading, c.Text)
		case roleTrailing:
			if sig && isExecutable(c.Text) && items[idx].unterminated(tokens, c, idx, len(items)) {
				att[idx].endExec = append(att[idx].endExec, c.Text)
				continue
			}
			if sig && isExecutable(c.Text) {
				return "", fmt.Errorf("%w: %s", ErrUnplaceableComment, abbreviate(c.Text))
			}
			att[idx].trailing = append(att[idx].trailing, c.Text)
		case roleInner:
			it := items[idx]
			if att[idx].verbatim {
				continue // written with the statement
			}
			if !sig && stmtOf[idx] >= 0 {
				att[idx].inner = append(att[idx].inner, c)
				continue
			}
			if sig {
				if isHint(c.Text) || isExecutable(c.Text) {
					// An optimizer hint or an executable comment directly
					// after a statement keyword (SELECT /*+ H */,
					// INSERT /*!40000 IGNORE */) stays there.
					if occs[idx] == nil {
						occs[idx] = map[string]*hintOccs{}
					}
					if h, ok := it.hintSlot(tokens, c, occs[idx]); ok {
						att[idx].hints = append(att[idx].hints, h)
						continue
					}
				}
				if isExecutable(c.Text) && it.endsBefore(tokens, c) {
					// After the last token of the statement, as mysqldump
					// writes table options: ") ENGINE=InnoDB /*!40100 .. */;".
					att[idx].endExec = append(att[idx].endExec, c.Text)
					continue
				}
				return "", fmt.Errorf("%w: %s", ErrUnplaceableComment, abbreviate(c.Text))
			}
			att[idx].leading = append(att[idx].leading, c.Text)
		case roleTail:
			if sig && isExecutable(c.Text) && items[idx].unterminated(tokens, c, idx, len(items)) {
				att[idx].endExec = append(att[idx].endExec, c.Text)
				continue
			}
			if sig && isExecutable(c.Text) {
				return "", fmt.Errorf("%w: %s", ErrUnplaceableComment, abbreviate(c.Text))
			}
			tail = append(tail, c.Text)
		}
	}

	var sb strings.Builder
	prevEndsInLine := false // the text written so far ends in a line comment
	prevBatch := false      // last emitted item, ignoring empty semicolons
	si := 0                 // index into stmts
	for i, it := range items {
		a := att[i]
		var chunk strings.Builder
		endsInLine := false
		if it.empty && spans != nil && spans[i] != nil {
			// Executable comments and their ';': the statement, as written.
			for _, l := range a.leading {
				chunk.WriteString(l)
				chunk.WriteString("\n")
			}
			chunk.WriteString(spans[i].text)
		} else if it.empty {
			// A bare ';' with comments before it. If one of them is an
			// executable comment (/*!...*/;) the comment is the statement and
			// keeps its ';'; otherwise they are plain comments and the stray
			// ';' is dropped, as the formatter drops every empty statement.
			text := strings.Join(a.leading, "\n")
			chunk.WriteString(text)
			if hasExecutable(a.leading) {
				if isLineText(lastComment(a.leading)) {
					chunk.WriteString("\n")
				}
				chunk.WriteString(";")
			} else {
				endsInLine = isLineText(lastComment(a.leading))
			}
		} else {
			for _, l := range a.leading {
				chunk.WriteString(l)
				chunk.WriteString("\n")
			}
			stmt := stmts[si]
			si++
			if spans != nil && spans[i] != nil {
				stmt = spanStatement(spans[i], stmt)
			} else if a.verbatim {
				stmt = a.text
			} else if len(a.inner) > 0 {
				var rest []models.Comment
				stmt, rest, a.trailing = placeInner(stmt, it, tokens, a.inner, layout.Dialect, layout.HostSyntax, a.trailing)
				// Comments that have no place in the rendered statement
				// go in front of it, in source order.
				for _, c := range rest {
					chunk.WriteString(c.Text)
					chunk.WriteString("\n")
				}
			}
			if len(a.hints) > 0 {
				var err error
				if stmt, err = insertHints(stmt, a.hints, layout.HostSyntax, layout.Dialect); err != nil {
					return "", err
				}
			}
			if len(a.endExec) > 0 {
				stmt = appendExecutable(stmt, a.endExec)
			}
			chunk.WriteString(stmt)
			if i < len(items)-1 && !it.batch && !items[i+1].execute {
				// A PL/SQL unit may already carry its own ";" (see
				// FormatStatementChecked); a second one would add an empty
				// statement.
				if (!layout.terminated(si-1, len(stmts)) || !strings.HasSuffix(stmt, ";")) && !layout.unterminated(si-1, len(stmts)) {
					chunk.WriteString(layout.Terminator)
				}
			} else if i == len(items)-1 && layout.terminated(si-1, len(stmts)) && !strings.HasSuffix(stmt, ";") {
				chunk.WriteString(";")
			}
		}
		for i, t := range a.trailing {
			if i > 0 && isLineText(a.trailing[i-1]) {
				chunk.WriteString("\n") // a line comment runs to the end of its line
			} else {
				chunk.WriteString(" ")
			}
			chunk.WriteString(t)
		}
		if chunk.Len() == 0 {
			continue
		}
		if sb.Len() > 0 {
			gap := layout.Gap
			if it.batch || prevBatch {
				gap = "\n"
			} else if (prevEndsInLine || len(a.leading) > 0) && !strings.Contains(gap, "\n") {
				gap = "\n"
			}
			sb.WriteString(gap)
		}
		sb.WriteString(chunk.String())
		if len(a.trailing) > 0 {
			endsInLine = isLineText(lastComment(a.trailing))
		}
		prevEndsInLine = endsInLine
		prevBatch = it.batch
	}
	for _, t := range tail {
		sb.WriteString("\n")
		sb.WriteString(t)
	}
	return sb.String(), nil
}

// isLineText reports whether a comment runs to the end of its line: -- and
// MySQL # comments, as opposed to /* */.
func isLineText(text string) bool { return text != "" && !strings.HasPrefix(text, "/*") }

// normalizeCommentText uses LF endings. A line comment loses the CR it can
// retain from a source CRLF terminator, and any other CR in it becomes a
// space: as a line feed it would end the comment and turn the rest of its
// text into SQL.
func normalizeCommentText(text string) string {
	if isLineText(text) {
		return strings.ReplaceAll(strings.TrimSuffix(text, "\r"), "\r", " ")
	}
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

func hasExecutable(comments []string) bool {
	return slices.ContainsFunc(comments, isExecutable)
}

func lastComment(c []string) string {
	if len(c) == 0 {
		return ""
	}
	return c[len(c)-1]
}

// unterminated reports whether layout.Unterminated marks statement i of n.
func (layout CommentLayout) unterminated(i, n int) bool {
	return i < n && layout.Unterminated.Has(i)
}

// terminated reports whether layout.Terminated marks statement i of n.
func (layout CommentLayout) terminated(i, n int) bool {
	return len(layout.Terminated) == n && i >= 0 && i < n && layout.Terminated[i]
}

// joinPlain joins statements without comments.
func joinPlain(stmts []string, layout CommentLayout) string {
	var sb strings.Builder
	for i, s := range stmts {
		if i > 0 {
			if !isBatchText(stmts[i-1], layout.Dialect) && !layout.unterminated(i-1, len(stmts)) &&
				(!layout.terminated(i-1, len(stmts)) || !strings.HasSuffix(stmts[i-1], ";")) {
				sb.WriteString(layout.Terminator)
			}
			if isBatchText(s, layout.Dialect) || isBatchText(stmts[i-1], layout.Dialect) {
				sb.WriteByte('\n')
			} else {
				sb.WriteString(layout.Gap)
			}
		}
		sb.WriteString(s)
	}
	if last := len(stmts) - 1; layout.terminated(last, len(stmts)) && stmts[last] != "" && !strings.HasSuffix(stmts[last], ";") {
		sb.WriteByte(';')
	}
	return sb.String()
}

func isBatchText(s, dialect string) bool {
	return isSQLServerDialect(dialect) && batch.IsText(s)
}

func isSQLServerDialect(d string) bool {
	switch strings.ToLower(d) {
	case "sqlserver", "mssql", "tsql":
		return true
	}
	return false
}

// joinHoisted is the fallback used when statements cannot be matched to the
// source: all comments go in front of the first statement.
func joinHoisted(stmts []string, comments []models.Comment, layout CommentLayout) (string, error) {
	var sb strings.Builder
	for _, c := range comments {
		if isSignificantComment(c.Text) {
			return "", fmt.Errorf("%w: %s", ErrUnplaceableComment, abbreviate(c.Text))
		}
		sb.WriteString(normalizeCommentText(c.Text))
		sb.WriteString("\n")
	}
	sb.WriteString(joinPlain(stmts, layout))
	return sb.String(), nil
}

// item is one ';'-terminated run of tokens: a statement, or (empty) a bare
// ';' standing where a statement would be.
type item struct {
	first, last int // token indexes of the statement (first > last for empty)
	term        int // index of the terminating ';' token, -1 when absent
	empty       bool
	batch       bool
	execute     bool // SQL*Plus execute line, without a separate AST statement
	// start and end bound the item in the source: start is the first token
	// (or, for an empty item, its ';'), end is just past the terminator (or
	// the last token).
	start, end models.Location
}

// batchesAgree reports whether the GO items of the source are the rendered
// GO statements, one for one.
func batchesAgree(items []item, stmts []string, dialect string) bool {
	si := 0
	for _, it := range items {
		if it.empty {
			continue
		}
		if it.batch != (isBatchText(stmts[si], dialect) || (it.execute && stmts[si] == "/")) {
			return false
		}
		si++
	}
	return true
}

// startsAgree reports whether, when the parser's statement starts are known,
// every statement item begins at its start, one for one.
func startsAgree(items []item, starts []models.Location) bool {
	if starts == nil {
		return true
	}
	j := 0
	for _, it := range items {
		if it.empty {
			continue
		}
		if j >= len(starts) || it.start != starts[j] {
			return false
		}
		j++
	}
	return j == len(starts)
}

// splitItems splits tokens into statements and, in SQL Server, GO lines: those
// at layout.Batches, or those batch.End recognizes when it is nil. Statements
// begin at layout.Starts when it is set (see splitAtStarts) and are otherwise
// cut at every ';'.
func splitItems(tokens []models.TokenWithSpan, layout CommentLayout) []item {
	var items []item
	sqlServer := isSQLServerDialect(layout.Dialect)
	byStarts := layout.Starts != nil
	nextBatch, nextStart := 0, 0
	cur := item{first: -1, term: -1}
	// pending holds the ';' tokens seen in cur since its last other token
	// (byStarts only): the first ends the statement unless another of its
	// tokens follows, the others are stray empty statements.
	var pending []int
	flush := func() {
		if cur.first >= 0 {
			if len(pending) > 0 {
				cur.term = pending[0]
				cur.end = tokens[pending[0]].End
			}
			items = append(items, cur)
			for _, k := range pending[min(1, len(pending)):] {
				items = append(items, item{first: k, last: k - 1, term: k, empty: true, start: tokens[k].Start, end: tokens[k].End})
			}
		}
		pending = pending[:0]
		cur = item{first: -1, term: -1}
	}
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if sqlServer {
			end, ok := 0, false
			if layout.Batches == nil {
				end, ok = batch.End(tokens, i)
			} else if nextBatch < len(layout.Batches) && t.Start == layout.Batches[nextBatch] {
				nextBatch++
				end, _, ok = batch.Line(tokens, i)
				if !ok {
					end = i + 1
				}
				ok = true
			}
			if ok {
				flush()
				if byStarts && nextStart < len(layout.Starts) && t.Start == layout.Starts[nextStart] {
					nextStart++
				}
				items = append(items, item{first: i, last: end - 1, term: -1, batch: true, start: t.Start, end: tokens[end-1].End})
				i = end - 1
				continue
			}
		}
		if t.Token.Type == models.TokenTypeEOF {
			continue
		}
		if byStarts && nextStart < len(layout.Starts) && t.Start == layout.Starts[nextStart] {
			nextStart++
			flush()
			cur.first, cur.start = i, t.Start
		}
		if t.Token.Type == models.TokenTypeSemicolon {
			switch {
			case cur.first < 0:
				items = append(items, item{first: i, last: i - 1, term: i, empty: true, start: t.Start, end: t.End})
			case byStarts:
				pending = append(pending, i)
			default:
				cur.term = i
				cur.end = t.End
				flush()
			}
			continue
		}
		if cur.first < 0 {
			cur.first = i
			cur.start = t.Start
		}
		pending = pending[:0]
		cur.last = i
		cur.end = t.End
	}
	flush()
	return items
}

// unterminated reports whether the item is the last statement of the source
// and no token, ';' included, lies between its last token and the comment, so
// that the comment still belongs to the statement.
func (it item) unterminated(tokens []models.TokenWithSpan, c models.Comment, idx, n int) bool {
	if it.empty || idx != n-1 || !it.endsBefore(tokens, c) {
		return false
	}
	if j := it.last + 1; j < len(tokens) && tokens[j].Token.Type != models.TokenTypeEOF && !before(c.Start, tokens[j].Start) {
		return false
	}
	return true
}

// endsBefore reports whether c lies after the last token of the statement.
func (it item) endsBefore(tokens []models.TokenWithSpan, c models.Comment) bool {
	if it.empty || it.first < 0 || it.last < it.first || it.last >= len(tokens) {
		return false
	}
	return !before(c.Start, tokens[it.last].End)
}

// appendExecutable writes executable comments after the rendered statement,
// before its terminating ';' when it has one.
func appendExecutable(stmt string, comments []string) string {
	body, term := stmt, ""
	if trimmed := strings.TrimRight(stmt, " \t\r\n"); strings.HasSuffix(trimmed, ";") {
		body, term = strings.TrimSuffix(trimmed, ";"), ";"
	}
	var sb strings.Builder
	sb.WriteString(body)
	for _, c := range comments {
		sb.WriteByte(' ')
		sb.WriteString(c)
	}
	sb.WriteString(term)
	return sb.String()
}

// placedHint is an optimizer hint written right after a statement keyword:
// the ordinal-th occurrence (0-based) of keyword among the total occurrences
// of that word in the statement, e.g. the hint in
// "WITH c AS (SELECT /*+ MATERIALIZE */ ...) SELECT ..." is the first of two
// SELECT keywords.
type placedHint struct {
	text    string
	keyword string
	ordinal int
	total   int
	// sigs holds the context signature (see occurrenceSig) of every
	// occurrence of keyword in the source statement, in source order. The
	// rendered statement must show the same occurrences, possibly reordered
	// by the renderer (Oracle START WITH before CONNECT BY), for the hint to
	// be placed. nil skips the check.
	sigs []string
}

// hintOccs lists the occurrences of one hint keyword in a source statement:
// their token indexes and context signatures (occurrenceSig), in source
// order. It is computed once per statement and keyword and shared by every
// hint on that keyword.
type hintOccs struct {
	idx  []int
	sigs []string
}

// hintSlot reports whether c lies directly after a keyword that can carry a
// hint (SELECT, INSERT, UPDATE, DELETE, MERGE, REPLACE) of the statement, and
// where that keyword is among the statement's occurrences of the same word.
// cache holds the occurrences of each keyword in the statement, filled on
// first use.
func (it item) hintSlot(tokens []models.TokenWithSpan, c models.Comment, cache map[string]*hintOccs) (placedHint, bool) {
	if it.empty || it.first < 0 || it.first == it.last {
		return placedHint{}, false
	}
	// j is the last token of the statement that starts before the comment;
	// the comment must lie between it and the next token.
	n := sort.Search(it.last-it.first+1, func(k int) bool {
		return before(c.Start, tokens[it.first+k].Start)
	})
	j := it.first + n - 1
	if j < it.first || j >= it.last || before(c.Start, tokens[j].End) || !before(c.Start, tokens[j+1].Start) {
		return placedHint{}, false
	}
	kw, ok := hintKeyword(tokens[j].Token)
	if !ok {
		return placedHint{}, false
	}
	occ := cache[kw]
	if occ == nil {
		occ = &hintOccs{}
		span := tokens[it.first : it.last+1]
		for k := it.first; k <= it.last; k++ {
			if w, isWord := wordToken(tokens[k].Token); isWord && strings.EqualFold(w, kw) {
				occ.idx = append(occ.idx, k)
				occ.sigs = append(occ.sigs, occurrenceSig(span, k-it.first))
			}
		}
		cache[kw] = occ
	}
	ordinal := sort.SearchInts(occ.idx, j)
	return placedHint{text: c.Text, keyword: kw, ordinal: ordinal, total: len(occ.idx), sigs: occ.sigs}, true
}

// occurrenceSig returns a signature of the context of the keyword at
// tokens[k]: the last few words before it and the first few words after it
// within its parenthesized scope, upper-cased, ignoring punctuation, string
// literals and the optional AS keyword. The signature tells apart nested
// SELECTs that the renderer may write in another order than the source, as
// in "CONNECT BY ... IN (SELECT 1 FROM u) START WITH ... IN (SELECT 2 ...)".
func occurrenceSig(tokens []models.TokenWithSpan, k int) string {
	const nBefore, nAfter = 3, 4
	var before, after []string
	for i := k - 1; i >= 0 && len(before) < nBefore; i-- {
		if w, ok := sigWord(tokens[i].Token); ok {
			before = append(before, w)
		}
	}
	depth := 0
	for i := k + 1; i < len(tokens) && len(after) < nAfter; i++ {
		switch tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
			continue
		case models.TokenTypeRParen:
			depth--
			continue
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			depth = -1
		}
		if depth < 0 {
			break
		}
		if w, ok := sigWord(tokens[i].Token); ok {
			after = append(after, w)
		}
	}
	var sb strings.Builder
	for _, b := range slices.Backward(before) {
		sb.WriteString(b)
		sb.WriteByte(' ')
	}
	sb.WriteByte('|')
	for _, w := range after {
		sb.WriteByte(' ')
		sb.WriteString(w)
	}
	return sb.String()
}

// sigWord returns the upper-case text of a word, quoted name or number token
// for occurrenceSig. String literals (whose escaping a renderer may change),
// punctuation and AS (which a renderer may add before an alias) are skipped.
func sigWord(tok models.Token) (string, bool) {
	if tok.Type == models.TokenTypeNumber {
		return tok.Value, tok.Value != ""
	}
	if tok.Quote != 0 && tok.Value != "" && (tok.Type == models.TokenTypeIdentifier || tok.Type == models.TokenTypeDoubleQuotedString) {
		return strings.ToUpper(tok.Value), true
	}
	w, ok := wordToken(tok)
	if !ok || strings.EqualFold(w, "AS") {
		return "", false
	}
	return strings.ToUpper(w), true
}

// hintKeyword returns the upper-case keyword of tok when it is an unquoted
// statement keyword that can carry an optimizer hint.
func hintKeyword(tok models.Token) (string, bool) {
	w, ok := wordToken(tok)
	if !ok {
		return "", false
	}
	switch kw := strings.ToUpper(w); kw {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE":
		return kw, true
	}
	return "", false
}

// wordToken returns the text of tok when it is an unquoted word (a keyword or
// bare identifier), not a string literal or quoted name.
func wordToken(tok models.Token) (string, bool) {
	if tok.Quote != 0 || tok.Value == "" {
		return "", false
	}
	switch tok.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeByteStringLiteral,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral,
		models.TokenTypeNumber:
		return "", false
	}
	for i := 0; i < len(tok.Value); i++ {
		if !isWordByte(tok.Value[i]) {
			return "", false
		}
	}
	return tok.Value, true
}

func isWordByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '$' || b >= 0x80
}

type commentRole int

const (
	roleLeading commentRole = iota
	roleTrailing
	roleInner
	roleTail
)

// locateComment finds the item a comment belongs to and its role there.
// Items are in source order and do not overlap, so the item is found by
// binary search: the first one that ends after the comment starts.
func locateComment(items []item, c models.Comment) (int, commentRole) {
	if len(items) == 0 {
		return 0, roleTail
	}
	i := sort.Search(len(items), func(i int) bool { return before(c.Start, items[i].end) })
	if i < len(items) {
		it := items[i]
		if before(c.Start, it.start) {
			// Between the previous item and this one (or before the first).
			if i > 0 && !it.empty && c.Start.Line == items[i-1].end.Line {
				return i - 1, roleTrailing
			}
			return i, roleLeading
		}
		return i, roleInner
	}
	last := items[len(items)-1]
	if c.Start.Line == last.end.Line {
		return len(items) - 1, roleTrailing
	}
	return len(items) - 1, roleTail
}

// before reports whether a is strictly earlier than b.
func before(a, b models.Location) bool {
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Column < b.Column
}

// isHint reports whether text is an optimizer hint comment, /*+ ... */.
func isHint(text string) bool { return strings.HasPrefix(text, "/*+") }

// isExecutable reports whether text is a MySQL/MariaDB executable comment,
// /*! ... */ or /*M! ... */, whose content the server runs.
func isExecutable(text string) bool {
	return strings.HasPrefix(text, "/*!") || strings.HasPrefix(text, "/*M!")
}

// isLineHint reports whether text is an Oracle line hint, --+ ... . It is
// significant like /*+ */ but cannot be written inline after a keyword (it
// would swallow the rest of the line), so it is never placed, only refused
// when it sits inside a statement.
func isLineHint(text string) bool { return strings.HasPrefix(text, "--+") }

// isSignificantComment reports whether a comment affects how the database
// runs the statement.
func isSignificantComment(text string) bool {
	return isHint(text) || isLineHint(text) || isExecutable(text)
}

// insertHints writes each hint after the keyword it followed in the source:
// "SELECT a FROM t" becomes "SELECT /*+ H */ a FROM t". A hint on the first
// word of the statement needs the rendered statement to start with that word.
// A hint on a later keyword (a SELECT inside a CTE or subquery) needs the
// rendered statement to have as many occurrences of the word as the source,
// and goes after the same one; otherwise the hint has no place to go and the
// call fails with ErrUnplaceableComment.
func insertHints(stmt string, hints []placedHint, host models.HostSyntax, dialect ...string) (string, error) {
	type insertion struct {
		at   int // byte offset just after the keyword
		text string
	}
	ins := make([]insertion, 0, len(hints))
	words := map[string][]wordOcc{} // upper-case word -> occurrences in stmt
	matchers := map[string]*occMatcher{}
	scanned := false
	for _, h := range hints {
		if h.ordinal == 0 && h.total >= 1 {
			if end, ok := leadingWordEnd(stmt, h.keyword); ok {
				ins = append(ins, insertion{end, h.text})
				continue
			}
		}
		if !scanned {
			var d string
			if len(dialect) > 0 {
				d = dialect[0]
			}
			var err error
			words, err = wordEnds(stmt, d, host)
			if err != nil {
				return "", fmt.Errorf("%w: rendered statement: %v", ErrUnplaceableComment, err)
			}
			scanned = true
		}
		occs := words[h.keyword]
		if len(occs) != h.total || h.ordinal >= len(occs) {
			return "", fmt.Errorf("%w: %s (rendered statement does not keep the %s it follows)", ErrUnplaceableComment, abbreviate(h.text), h.keyword)
		}
		m := matchers[h.keyword]
		if m == nil || !m.covers(h.sigs) {
			m = newOccMatcher(h.sigs, occs)
			matchers[h.keyword] = m
		}
		at, ok := m.match(h, occs)
		if !ok {
			return "", fmt.Errorf("%w: %s (rendered statement reorders the %s it follows)", ErrUnplaceableComment, abbreviate(h.text), h.keyword)
		}
		ins = append(ins, insertion{at, h.text})
	}
	// Write the statement once with every hint in place; hints at one offset
	// keep their source order.
	sort.SliceStable(ins, func(a, b int) bool { return ins[a].at < ins[b].at })
	var sb strings.Builder
	n := len(stmt)
	for _, in := range ins {
		n += len(in.text) + 1
	}
	sb.Grow(n)
	prev := 0
	for _, in := range ins {
		sb.WriteString(stmt[prev:in.at])
		sb.WriteByte(' ')
		sb.WriteString(in.text)
		prev = in.at
	}
	sb.WriteString(stmt[prev:])
	return sb.String(), nil
}

// occMatcher finds, for the hints on one keyword of one statement, the
// rendered occurrence of the keyword each hint followed in the source. When
// the rendered occurrences have the same context signatures in the same order
// as the source ones, that is the one with the same ordinal. When the renderer
// wrote them in another order, it is the one whose signature matches,
// provided that signature is unique on both sides; otherwise the keyword
// cannot be identified. The signatures are compared once per statement and
// keyword, not once per hint.
type occMatcher struct {
	sigs []string // the source signatures it was built for
	same bool     // the rendered occurrences have the same signatures in order
	// For a reordered statement: how often each signature occurs in the
	// source, and how often and (when once) where in the rendered statement.
	inSource map[string]int
	rendered map[string]int
	at       map[string]int
}

func newOccMatcher(sigs []string, occs []wordOcc) *occMatcher {
	m := &occMatcher{sigs: sigs}
	if sigs == nil || len(sigs) != len(occs) {
		return m
	}
	m.same = true
	for i := range occs {
		if occs[i].sig != sigs[i] {
			m.same = false
			break
		}
	}
	if m.same {
		return m
	}
	m.inSource = make(map[string]int, len(sigs))
	for _, s := range sigs {
		m.inSource[s]++
	}
	m.rendered = make(map[string]int, len(occs))
	m.at = make(map[string]int, len(occs))
	for _, o := range occs {
		m.rendered[o.sig]++
		m.at[o.sig] = o.end
	}
	return m
}

// covers reports whether m was built for exactly sigs (the same shared
// slice, as every hint on a keyword of one statement carries).
func (m *occMatcher) covers(sigs []string) bool {
	if len(sigs) != len(m.sigs) {
		return false
	}
	return len(sigs) == 0 || &sigs[0] == &m.sigs[0]
}

// match returns the end offset of the rendered occurrence that h followed,
// for a hint whose sigs m covers; ok is false when it cannot be identified.
func (m *occMatcher) match(h placedHint, occs []wordOcc) (at int, ok bool) {
	if h.sigs == nil {
		return occs[h.ordinal].end, true
	}
	if len(h.sigs) != len(occs) {
		return 0, false
	}
	if m.same {
		return occs[h.ordinal].end, true
	}
	want := h.sigs[h.ordinal]
	if m.inSource[want] != 1 || m.rendered[want] != 1 {
		return 0, false
	}
	return m.at[want], true
}

// leadingWordEnd returns the end offset of the first word of stmt when it is
// keyword.
func leadingWordEnd(stmt, keyword string) (int, bool) {
	i := 0
	for i < len(stmt) && (stmt[i] == ' ' || stmt[i] == '\t' || stmt[i] == '\n' || stmt[i] == '\r') {
		i++
	}
	j := i
	for j < len(stmt) && (stmt[j] >= 'A' && stmt[j] <= 'Z' || stmt[j] >= 'a' && stmt[j] <= 'z') {
		j++
	}
	return j, strings.EqualFold(stmt[i:j], keyword)
}

// wordOcc is one occurrence of a hint keyword in a rendered statement: the
// byte offset just after it and its context signature (occurrenceSig).
type wordOcc struct {
	end int
	sig string
}

// wordEnds uses the active dialect's lexer so quote, escape, and delimited
// identifier rules are identical to those used to parse the statement.
func wordEnds(stmt, dialect string, host models.HostSyntax) (map[string][]wordOcc, error) {
	out := map[string][]wordOcc{}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	// Executable comments (/*! .. */) stay comments: this code reproduces or
	// classifies the source text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	tkz.SetHostSyntax(host)
	tokens, err := tkz.TokenizeString(stmt)
	if err != nil {
		return nil, err
	}
	lineStart := make([]int, 1, strings.Count(stmt, "\n")+1)
	for i := range stmt {
		if stmt[i] == '\n' {
			lineStart = append(lineStart, i+1)
		}
	}
	for k, tok := range tokens {
		w, ok := hintKeyword(tok.Token)
		if !ok || tok.Start.Line < 1 || tok.Start.Line > len(lineStart) ||
			tok.End.Line < 1 || tok.End.Line > len(lineStart) {
			continue
		}
		start := lineStart[tok.Start.Line-1] + tok.Start.Column - 1
		end := lineStart[tok.End.Line-1] + tok.End.Column - 1
		if start < 0 || end > len(stmt) || start >= end {
			continue
		}
		if start > 0 && (stmt[start-1] == '.' || stmt[start-1] == '@' || stmt[start-1] == ':') {
			continue
		}
		out[w] = append(out[w], wordOcc{end: end, sig: occurrenceSig(tokens, k)})
	}
	return out, nil
}

func abbreviate(s string) string {
	if len(s) > 40 {
		return s[:37] + "..."
	}
	return s
}

// BatchPositions returns the source positions of the GO separators of tree
// for CommentLayout.Batches. The result is non-nil, also for a tree without
// separators, so that the comment layer follows the parser's boundaries.
func BatchPositions(tree *ast.AST) []models.Location {
	out := []models.Location{}
	if tree == nil {
		return out
	}
	for _, stmt := range tree.Statements {
		if sep, ok := stmt.(*ast.BatchSeparator); ok && sep != nil {
			out = append(out, sep.Pos)
		}
	}
	return out
}

// StatementPositions returns the source start position of every statement of
// tree (ast.AST.StatementStarts) for CommentLayout.Starts, or nil when the
// tree does not carry one per statement (it was built by hand or from tokens
// without positions), in which case the comment layer splits at ';'.
func StatementPositions(tree *ast.AST) []models.Location {
	if tree == nil || len(tree.StatementStarts) != len(tree.Statements) {
		return nil
	}
	return tree.StatementStarts
}

// renderedToken is a token of a rendered statement (its type and text) with
// its byte offsets.
type renderedToken struct {
	typ        models.TokenType
	value      string
	start, end int
}

// tokenizeRendered tokenizes a rendered statement with the dialect's lexer and
// returns its tokens (without EOF) with their byte offsets in stmt.
func tokenizeRendered(stmt, dialect string, host models.HostSyntax) ([]renderedToken, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	tkz.SetHostSyntax(host)
	// The tokens are borrowed from tkz (tokscratch); out keeps only their
	// types, texts (substrings of stmt or heap strings) and offsets.
	tokens, err := tokscratch.String(tkz, stmt)
	if err != nil {
		return nil, err
	}
	lineStart := make([]int, 1, strings.Count(stmt, "\n")+1)
	for i := range stmt {
		if stmt[i] == '\n' {
			lineStart = append(lineStart, i+1)
		}
	}
	out := make([]renderedToken, 0, len(tokens))
	for _, tok := range tokens {
		if tok.Token.Type == models.TokenTypeEOF {
			continue
		}
		if tok.Start.Line < 1 || tok.Start.Line > len(lineStart) || tok.End.Line < 1 || tok.End.Line > len(lineStart) {
			return nil, fmt.Errorf("token %q has no position", tok.Token.Value)
		}
		start := lineStart[tok.Start.Line-1] + tok.Start.Column - 1
		end := lineStart[tok.End.Line-1] + tok.End.Column - 1
		if start < 0 || end > len(stmt) || start > end {
			return nil, fmt.Errorf("token %q is outside the statement", tok.Token.Value)
		}
		out = append(out, renderedToken{typ: tok.Token.Type, value: tok.Token.Value, start: start, end: end})
	}
	return out, nil
}

// verbatimLayout writes a statement the renderer keeps as its source tokens
// (rendered) the way it was written: the source line breaks, the indentation
// relative to the statement's first token and every comment inside it. The
// rendered statement must consist of exactly the source tokens of it (plus a
// terminating ';' the renderer may add); otherwise ok is false.
func verbatimLayout(rendered string, it item, tokens []models.TokenWithSpan, comments []models.Comment, dialect string, host models.HostSyntax) (string, bool) {
	if it.empty || it.first < 0 || it.last < it.first || it.last >= len(tokens) {
		return "", false
	}
	src := tokens[it.first : it.last+1]
	rt, err := tokenizeRendered(rendered, dialect, host)
	if err != nil {
		return "", false
	}
	n := len(src)
	if len(rt) == n+1 && rt[n].typ == models.TokenTypeSemicolon {
		rt = rt[:n]
	} else if len(rt) == n-1 && n > 1 && src[n-1].Token.Type == models.TokenTypeSemicolon {
		// The source range includes the statement's ';' (the parser's
		// statement end), which the rendering leaves to the joiner.
		src, n = src[:n-1], n-1
	}
	if len(rt) != n {
		return "", false
	}
	for i := range src {
		if !strings.EqualFold(src[i].Token.Value, rt[i].value) {
			return "", false
		}
	}
	// Indentation is relative to the first token of the line the statement
	// starts on, which is not the statement's own when it follows another
	// statement on the same line.
	firstCol := src[0].Start.Column
	for j := it.first; j > 0 && tokens[j-1].Start.Line == src[0].Start.Line; j-- {
		firstCol = tokens[j-1].Start.Column
	}
	var sb strings.Builder
	sb.Grow(len(rendered) + 32)
	sb.WriteString(rendered[:rt[0].start])
	// Elements are the tokens and the comments between them, in source order.
	type elem struct {
		start, end models.Location
		text       string
		tok        int // index into src, -1 for a comment
		line       bool
	}
	elems := make([]elem, 0, n+len(comments))
	ci := 0
	for k := range src {
		for ci < len(comments) && before(comments[ci].Start, src[k].Start) {
			c := comments[ci]
			elems = append(elems, elem{start: c.Start, end: c.End, text: c.Text, tok: -1, line: isLineText(c.Text)})
			ci++
		}
		elems = append(elems, elem{start: src[k].Start, end: src[k].End, text: rendered[rt[k].start:rt[k].end], tok: k})
	}
	for ; ci < len(comments); ci++ {
		c := comments[ci]
		elems = append(elems, elem{start: c.Start, end: c.End, text: c.Text, tok: -1, line: isLineText(c.Text)})
	}
	for i, e := range elems {
		if i > 0 {
			p := elems[i-1]
			prevLine := p.end.Line
			if p.line {
				prevLine = p.start.Line // the line comment's end is the next line's start
			}
			switch d := e.start.Line - prevLine; {
			case d > 0:
				sb.WriteString(strings.Repeat("\n", d))
				sb.WriteString(strings.Repeat(" ", max(0, e.start.Column-firstCol)))
			case p.tok >= 0 && e.tok >= 0:
				sb.WriteString(rendered[rt[p.tok].end:rt[e.tok].start])
			default:
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(e.text)
	}
	if last := elems[len(elems)-1]; last.line {
		sb.WriteByte('\n')
	}
	sb.WriteString(rendered[rt[n-1].end:])
	return sb.String(), true
}

// VerbatimStatements reports, for every statement of tree, whether the
// renderer keeps it as its source tokens joined by single spaces
// (CommentLayout.Verbatim). It returns nil for a nil tree and when no
// statement is verbatim, which avoids an allocation on the common path.
func VerbatimStatements(tree *ast.AST) []bool {
	if tree == nil {
		return nil
	}
	var out []bool
	for i, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.UtilityStatement); !ok {
			continue
		}
		if out == nil {
			out = make([]bool, len(tree.Statements))
		}
		out[i] = true
	}
	return out
}

// tokenKey is the identity of a token for matching a source statement to its
// rendering: upper-cased text, so that keyword case and identifier quoting do
// not matter. String literals match any string literal (the renderer may
// re-escape them); ';' and the end of input match each other.
func tokenKey(tok models.Token) string {
	switch tok.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon:
		return ""
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeByteStringLiteral,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral:
		return "\x00s"
	}
	// The renderer writes a bare JOIN as INNER JOIN, which the lexer reads as
	// one token: both spellings are the same token.
	if v := strings.ToUpper(tok.Value); v != "INNER JOIN" {
		return v
	}
	return "JOIN"
}

// pairKeys returns, for every token of toks, its key joined with the key of
// the token after it, skipping AS (see pairNext). The pair identifies the token
// by its surroundings: "WHERE b", "FROM t".
func pairKeys[T any](toks []T, key func(T) string) []string {
	out := make([]string, len(toks))
	for i := range toks {
		next := ""
		if i+1 < len(toks) {
			next = key(toks[i+1])
		}
		if next == keyAs { // see pairNext
			next = ""
			if i+2 < len(toks) {
				next = key(toks[i+2])
			}
		}
		out[i] = key(toks[i]) + "\x01" + next
	}
	return out
}

// placeInner writes the comments written inside a rendered statement back next
// to the tokens they were written against (see JoinWithComments). comments
// are in source order. It returns the statement with the comments that could
// be placed, those that could not (rest, in source order), and the trailing
// comments of the statement with the ones that sat after its last token put
// in front of trailing.
func placeInner(stmt string, it item, tokens []models.TokenWithSpan, comments []models.Comment, dialect string, host models.HostSyntax, trailing []string) (out string, rest []models.Comment, newTrailing []string) {
	if it.empty || it.first < 0 || it.last < it.first || it.last >= len(tokens) {
		return stmt, comments, trailing
	}
	src := tokens[it.first : it.last+1]
	work, atEnd := innerComments(comments, src[len(src)-1].End)
	newTrailing = trailing
	if len(atEnd) > 0 {
		newTrailing = slices.Concat(atEnd, trailing)
	}
	if len(work) == 0 {
		return stmt, nil, newTrailing
	}
	rt, err := tokenizeRendered(stmt, dialect, host)
	if err != nil || len(rt) == 0 {
		return stmt, work, newTrailing
	}
	scratch := getInnerScratch()
	defer putInnerScratch(scratch)
	var m innerMatcher
	m.init(src, rt, scratch, len(work) > innerGroupComments)
	// An insertion writes pre, text and post at offset at of stmt and
	// skips the skip bytes after it.
	type insertion struct {
		at, skip        int
		pre, text, post string
	}
	var insBuf [8]insertion
	ins := insBuf[:0]
	isSpace := func(b byte) bool { return b == ' ' || b == '\t' }
	// sep returns the blank a comment written in front of the rendered token
	// at offset at needs to stand apart from the token before it, as in
	// "SELECT 1 /* c */ ;" inside a T-SQL block. After an opening bracket the
	// comment stays next to it.
	sep := func(at int) string {
		if at == 0 || isSpace(stmt[at-1]) || stmt[at-1] == '\n' || stmt[at-1] == '(' || stmt[at-1] == '[' {
			return ""
		}
		return " "
	}
	for _, c := range work {
		n := sort.Search(len(src), func(k int) bool { return before(c.Start, src[k].Start) })
		prev, next := n-1, n // source tokens around the comment; next may be len(src)
		line := isLineText(c.Text)
		// A comment can sit inside one token: the tokenizer folds
		// U&'x' /* c */ UESCAPE '!' into a single literal and records the
		// comment separately. The renderer writes that token as one piece, so
		// the comment cannot go back inside it; it follows the token.
		inside := prev >= 0 && before(c.Start, src[prev].End)
		trails := inside || (prev >= 0 && next < len(src) && c.Start.Line == src[prev].End.Line &&
			(line || src[next].Start.Line > c.End.Line))
		if !trails && prev >= 0 && next < len(src) && c.Start.Line == src[prev].End.Line {
			// A block comment between two tokens of a line stays after the
			// first when the renderer starts a new line at the second.
			if r, ok := m.findNext(next); ok {
				ls := rt[r].start
				for ls > 0 && isSpace(stmt[ls-1]) {
					ls--
				}
				trails = ls > 0 && stmt[ls-1] == '\n'
			}
		}
		placed := false
		if trails {
			if r, ok := m.find(prev); ok {
				at := rt[r].end
				skip := 0
				post := ""
				if line {
					j := at
					for j < len(stmt) && isSpace(stmt[j]) {
						j++
					}
					if j < len(stmt) && stmt[j] != '\n' && stmt[j] != '\r' {
						post = "\n"
						skip = j - at
					}
				}
				ins = append(ins, insertion{at, skip, " ", c.Text, post})
				placed = true
			}
		}
		if !placed && next < len(src) {
			if r, ok := m.findNext(next); ok {
				at := rt[r].start
				ls := at
				for ls > 0 && isSpace(stmt[ls-1]) {
					ls--
				}
				switch {
				case ls == 0 || stmt[ls-1] == '\n':
					// The token starts a line: the comment gets a line of
					// its own with the same indentation.
					ind := stmt[ls:at]
					ins = append(ins, insertion{ls, 0, ind, c.Text, "\n"})
					placed = true
				case line:
					ins = append(ins, insertion{at, 0, sep(at), c.Text, "\n"})
					placed = true
				default:
					ins = append(ins, insertion{at, 0, sep(at), c.Text, " "})
					placed = true
				}
			}
		}
		if !placed {
			rest = append(rest, c)
		}
	}
	if len(ins) == 0 {
		return stmt, rest, newTrailing
	}
	slices.SortStableFunc(ins, func(a, b insertion) int { return cmp.Compare(a.at, b.at) })
	n := len(stmt)
	for _, in := range ins {
		n += len(in.pre) + len(in.text) + len(in.post)
	}
	var sb strings.Builder
	sb.Grow(n)
	prev := 0
	for _, in := range ins {
		if in.at < prev {
			// Inside whitespace an earlier insertion replaced: write the
			// comment here rather than lose it.
			sb.WriteString(in.pre)
			sb.WriteString(in.text)
			sb.WriteString(in.post)
			continue
		}
		sb.WriteString(stmt[prev:in.at])
		sb.WriteString(in.pre)
		sb.WriteString(in.text)
		sb.WriteString(in.post)
		prev = in.at + in.skip
	}
	sb.WriteString(stmt[prev:])
	return sb.String(), rest, newTrailing
}

// innerComments is splitInner without copying work when, as in source
// order, the comments that start before end come first.
func innerComments(comments []models.Comment, end models.Location) (work []models.Comment, atEnd []string) {
	k := 0
	for k < len(comments) && before(comments[k].Start, end) {
		k++
	}
	for i := k; i < len(comments); i++ {
		if before(comments[i].Start, end) {
			return splitInner(comments, end)
		}
	}
	if k == 0 {
		work = nil
	} else {
		work = comments[:k:k]
	}
	for _, c := range comments[k:] {
		atEnd = append(atEnd, c.Text)
	}
	return work, atEnd
}

// splitInner returns the comments that start before end (work) and the
// texts of the others (atEnd), each in the order of comments.
func splitInner(comments []models.Comment, end models.Location) (work []models.Comment, atEnd []string) {
	for _, c := range comments {
		if !before(c.Start, end) {
			atEnd = append(atEnd, c.Text)
		} else {
			work = append(work, c)
		}
	}
	return work, atEnd
}

// innerGroupComments is the number of comments in a statement above which
// innerMatcher groups the pair hashes in a map once instead of scanning them
// for every lookup.
const innerGroupComments = 16

// innerMemo is the number of find results innerMatcher remembers: a comment
// looks up the tokens on either side of it, and neighbouring comments share
// them.
const innerMemo = 8

// innerMatcher matches source tokens of a statement to its rendered tokens
// by the pair keys of pairKeys: source token i corresponds
// to the n-th rendered token whose pair key (its tokenKey and the tokenKey of
// the token after it) equals that of i, where n is the number of source
// tokens before i with that pair key, provided both sides hold the pair key
// equally often. Instead of building the keys it hashes them (pairHash) and
// confirms every hash match with tokenKeyEqual, which allocates nothing, and
// it only does so for the tokens find is asked about.
type innerMatcher struct {
	src     []models.TokenWithSpan
	rt      []renderedToken
	srcPair []uint64 // pair hash of each source token
	rtPair  []uint64 // pair hash of each rendered token

	// groups holds the source indexes and, offset by len(src), the rendered
	// indexes of each pair hash, in order. It is nil unless init was asked
	// to group.
	groups map[uint64][]int32

	// srcKeys and rtKeys are the pair keys of pairKeys, set only when a
	// token value holds the separator byte of the pair keys: then a pair
	// key equality need not be the equality of both token keys, so the
	// keys themselves are compared.
	srcKeys, rtKeys []string

	// resolved holds the result of every source token whose group has been
	// resolved; allocated on first use.
	resolved []innerFound

	memo  [innerMemo]innerFound
	found int // results stored in memo so far, the oldest overwritten first
}

// innerFound is a remembered result of innerMatcher.find.
type innerFound struct {
	src, rt int32
	ok      bool
	done    bool // resolved only: the group of this token is resolved
}

// innerScratch holds the pair hash slices of an innerMatcher between calls.
type innerScratch struct {
	src, rt []uint64
}

// maxInnerScratch is the largest slice capacity innerScratch keeps when it
// goes back to the pool, so one huge statement does not pin its memory.
const maxInnerScratch = 1 << 14

var innerScratchPool = sync.Pool{New: func() any { return new(innerScratch) }}

func getInnerScratch() *innerScratch {
	s, ok := innerScratchPool.Get().(*innerScratch)
	if !ok {
		s = new(innerScratch)
	}
	return s
}

func putInnerScratch(s *innerScratch) {
	if cap(s.src) > maxInnerScratch {
		s.src = nil
	}
	if cap(s.rt) > maxInnerScratch {
		s.rt = nil
	}
	s.src, s.rt = s.src[:0], s.rt[:0]
	innerScratchPool.Put(s)
}

// init hashes the pair keys of src and rt into the slices of scratch, and
// groups them by hash when group is set.
func (m *innerMatcher) init(src []models.TokenWithSpan, rt []renderedToken, scratch *innerScratch, group bool) {
	m.src, m.rt = src, rt
	m.srcPair = slices.Grow(scratch.src[:0], len(src))[:len(src)]
	m.rtPair = slices.Grow(scratch.rt[:0], len(rt))[:len(rt)]
	scratch.src, scratch.rt = m.srcPair, m.rtPair
	sep := false
	as, _ := tokenKeyHash(models.TokenTypeKeyword, keyAs)
	// Hash every token into the pair slice first, then mix each with the
	// next one in place.
	for i := range src {
		h, s := tokenKeyHash(src[i].Token.Type, src[i].Token.Value)
		m.srcPair[i] = h
		sep = sep || s
	}
	for i := range rt {
		h, s := tokenKeyHash(rt[i].typ, rt[i].value)
		m.rtPair[i] = h
		sep = sep || s
	}
	if sep {
		m.srcKeys = pairKeys(src, func(t models.TokenWithSpan) string { return tokenKey(t.Token) })
		m.rtKeys = pairKeys(rt, func(t renderedToken) string { return tokenKey(models.Token{Type: t.typ, Value: t.value}) })
		for i, k := range m.srcKeys {
			m.srcPair[i] = stringHash(k)
		}
		for i, k := range m.rtKeys {
			m.rtPair[i] = stringHash(k)
		}
	} else {
		mixPairs(m.srcPair, as)
		mixPairs(m.rtPair, as)
	}
	if group {
		m.groups = make(map[uint64][]int32, len(src))
		for i, h := range m.srcPair {
			m.groups[h] = append(m.groups[h], int32(i))
		}
		for j, h := range m.rtPair {
			m.groups[h] = append(m.groups[h], int32(len(src)+j))
		}
	}
}

// mixPairs turns the token hashes h into pair hashes: h[i] mixed with
// h[i+1], and with the hash of the empty key for the last token (whose next
// key pairKeys leaves empty). as is the hash of the AS keyword, which the
// next token skips as pairNext does.
func mixPairs(h []uint64, as uint64) {
	for i := range h {
		next := uint64(keyHashOffset)
		switch {
		case i+1 < len(h) && h[i+1] != as:
			next = h[i+1]
		case i+2 < len(h):
			next = h[i+2]
		}
		h[i] = pairHash(h[i], next)
	}
}

// pairHash mixes the key hashes of a token and the token after it.
func pairHash(a, b uint64) uint64 {
	h := a ^ (b * 0x9e3779b97f4a7c15)
	h ^= h >> 32
	return h * 0xd6e8feb86659fd93
}

// find returns the rendered token that corresponds to source token i, as
// described for innerMatcher.
func (m *innerMatcher) find(i int) (int, bool) {
	for k := range min(m.found, innerMemo) {
		if f := m.memo[k]; int(f.src) == i {
			return int(f.rt), f.ok
		}
	}
	r, ok := m.match(i)
	m.memo[m.found%innerMemo] = innerFound{src: int32(i), rt: int32(r), ok: ok}
	m.found++
	return r, ok
}

// findNext is find for the token after a comment. The renderer drops the AS of
// a table alias; the alias then stands where AS was.
func (m *innerMatcher) findNext(i int) (int, bool) {
	r, ok := m.find(i)
	if !ok && i+1 < len(m.src) && isAs(m.srcAt(i)) {
		return m.find(i + 1)
	}
	return r, ok
}

// match is find without the memo.
func (m *innerMatcher) match(i int) (int, bool) {
	if m.groups != nil {
		if m.resolved == nil {
			m.resolved = make([]innerFound, len(m.src))
		}
		if !m.resolved[i].done {
			m.resolveGroup(m.srcPair[i])
		}
		f := m.resolved[i]
		return int(f.rt), f.ok
	}
	h := m.srcPair[i]
	ord, total := 0, 0
	at, count := 0, 0
	for k, x := range m.srcPair {
		if x == h && (k == i || m.srcPairEqual(k, i)) {
			if k < i {
				ord++
			}
			total++
		}
	}
	for j, x := range m.rtPair {
		if x == h && m.crossPairEqual(i, j) {
			if count == ord {
				at = j
			}
			count++
		}
	}
	if count != total || ord >= count {
		return 0, false
	}
	return at, true
}

// resolveGroup resolves every source token whose pair hash is h in one pass
// over the group, so that a pair repeated many times costs one scan however
// many of its tokens carry a comment. A hash collision may put tokens with
// different pair keys in one group; the exact comparisons tell them apart
// and they are tracked as separate classes.
func (m *innerMatcher) resolveGroup(h uint64) {
	type class struct {
		rep, total int
		rts        []int
	}
	type member struct{ k, class, ord int }
	var classes []class
	var srcs []member
	members := m.groups[h]
	// Source indexes come first in a group, so every class is complete
	// before the first rendered index.
	for _, x := range members {
		k := int(x)
		if k >= len(m.src) {
			break
		}
		c := 0
		for c < len(classes) && !m.srcPairEqual(classes[c].rep, k) {
			c++
		}
		if c == len(classes) {
			classes = append(classes, class{rep: k})
		}
		srcs = append(srcs, member{k: k, class: c, ord: classes[c].total})
		classes[c].total++
	}
	for _, x := range members[len(srcs):] {
		j := int(x) - len(m.src)
		for c := range classes {
			if m.crossPairEqual(classes[c].rep, j) {
				classes[c].rts = append(classes[c].rts, j)
				break
			}
		}
	}
	for _, s := range srcs {
		c := classes[s.class]
		f := innerFound{src: int32(s.k), done: true}
		if len(c.rts) == c.total && s.ord < len(c.rts) {
			f.rt, f.ok = int32(c.rts[s.ord]), true
		}
		m.resolved[s.k] = f
	}
}

// srcPairEqual reports whether the pair keys of source tokens a and b are
// equal.
func (m *innerMatcher) srcPairEqual(a, b int) bool {
	if m.srcKeys != nil {
		return m.srcKeys[a] == m.srcKeys[b]
	}
	ta, va := m.srcAt(a)
	tb, vb := m.srcAt(b)
	if !tokenKeyEqual(ta, va, tb, vb) {
		return false
	}
	ta, va = m.srcAt(pairNext(a, m.srcAt))
	tb, vb = m.srcAt(pairNext(b, m.srcAt))
	return tokenKeyEqual(ta, va, tb, vb)
}

// crossPairEqual reports whether the pair keys of source token i and
// rendered token j are equal.
func (m *innerMatcher) crossPairEqual(i, j int) bool {
	if m.srcKeys != nil {
		return m.srcKeys[i] == m.rtKeys[j]
	}
	ta, va := m.srcAt(i)
	tb, vb := m.rtAt(j)
	if !tokenKeyEqual(ta, va, tb, vb) {
		return false
	}
	ta, va = m.srcAt(pairNext(i, m.srcAt))
	tb, vb = m.rtAt(pairNext(j, m.rtAt))
	return tokenKeyEqual(ta, va, tb, vb)
}

// srcAt returns the type and value of source token i; past the end it is
// the end of input, whose key is the empty key pairKeys uses there.
func (m *innerMatcher) srcAt(i int) (models.TokenType, string) {
	if i >= len(m.src) {
		return models.TokenTypeEOF, ""
	}
	return m.src[i].Token.Type, m.src[i].Token.Value
}

// rtAt is srcAt for the rendered tokens.
func (m *innerMatcher) rtAt(j int) (models.TokenType, string) {
	if j >= len(m.rt) {
		return models.TokenTypeEOF, ""
	}
	return m.rt[j].typ, m.rt[j].value
}

// keyAs is the token key of the AS keyword.
const keyAs = "AS"

// isAs reports whether a token is the AS keyword.
func isAs(typ models.TokenType, v string) bool {
	c, k := tokenKeyClass(typ, v)
	return c == keyValue && upperEqual(k, keyAs)
}

// pairNext returns the index of the second token of the pair that starts at
// i: the token after it, or the one after that when it is AS. AS is optional
// before an alias, and the renderer writes it before a column alias and leaves
// it out before a table alias whatever the source had.
func pairNext(i int, at func(int) (models.TokenType, string)) int {
	if isAs(at(i + 1)) {
		return i + 2
	}
	return i + 1
}

// keyClass is the kind of a tokenKey: an upper-cased value, or the key all
// string literals share.
type keyClass uint8

const (
	keyValue keyClass = iota
	keyString
)

// tokenKeyClass returns what tokenKey compares for a token: its class and,
// for a value, the text whose upper-case form is the key ("" for ';' and
// the end of input, "JOIN" for INNER JOIN).
func tokenKeyClass(typ models.TokenType, v string) (keyClass, string) {
	switch typ {
	case models.TokenTypeEOF, models.TokenTypeSemicolon:
		return keyValue, ""
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeByteStringLiteral,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral:
		return keyString, ""
	}
	// Every rune of the upper-case form takes one to four bytes of v.
	if n := len("INNER JOIN"); len(v) >= n && len(v) <= utf8.UTFMax*n &&
		(v[0]|0x20 == 'i' || v[0] >= utf8.RuneSelf) && upperEqual(v, "INNER JOIN") {
		return keyValue, "JOIN"
	}
	return keyValue, v
}

// tokenKeyEqual reports whether tokenKey of the two tokens is the same,
// without building the keys.
func tokenKeyEqual(ta models.TokenType, va string, tb models.TokenType, vb string) bool {
	ca, ka := tokenKeyClass(ta, va)
	cb, kb := tokenKeyClass(tb, vb)
	return ca == cb && (ca == keyString || upperEqual(ka, kb))
}

// keyHashOffset and keyHashPrime are the 64-bit FNV-1a parameters of
// tokenKeyHash; keyHashOffset is the hash of the empty key.
const (
	keyHashOffset = 14695981039346656037
	keyHashPrime  = 1099511628211
)

// keyHashString is the hash of the key of every string literal.
const keyHashString = 0x5bd1e9955bd1e995

// tokenKeyHash returns a hash of tokenKey of the token: equal keys have
// equal hashes. sep reports that the value holds the byte pairKeys puts
// between two keys.
func tokenKeyHash(typ models.TokenType, v string) (h uint64, sep bool) {
	c, k := tokenKeyClass(typ, v)
	if c == keyString {
		return keyHashString, false
	}
	return upperHashSep(k)
}

// upperHashSep returns the FNV-1a hash of the runes of strings.ToUpper(v),
// one step per rune, computed without building the string, and reports
// whether v holds the pair key separator byte.
func upperHashSep(v string) (h uint64, sep bool) {
	h = keyHashOffset
	for i := 0; i < len(v); {
		c := v[i]
		if c < utf8.RuneSelf {
			sep = sep || c == pairKeySep
			h = (h ^ uint64(asciiUpper[c])) * keyHashPrime
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(v[i:])
		h = (h ^ uint64(unicode.ToUpper(r))) * keyHashPrime
		i += n
	}
	return h, sep
}

// pairKeySep is the byte pairKeys writes between the two keys of a pair.
const pairKeySep = '\x01'

// stringHash is the FNV-1a hash of the bytes of s.
func stringHash(s string) uint64 {
	h := uint64(keyHashOffset)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * keyHashPrime
	}
	return h
}

// upperEqual reports whether strings.ToUpper(a) == strings.ToUpper(b)
// without building either. strings.ToUpper maps every rune (an invalid byte
// reads as utf8.RuneError) with unicode.ToUpper, so the upper-case forms are
// equal exactly when the mapped rune sequences are. Unlike strings.EqualFold
// this does not equate the Kelvin sign with K.
func upperEqual(a, b string) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		ca, cb := a[i], b[j]
		if ca < utf8.RuneSelf && cb < utf8.RuneSelf {
			if asciiUpper[ca] != asciiUpper[cb] {
				return false
			}
			i++
			j++
			continue
		}
		ra, na := utf8.DecodeRuneInString(a[i:])
		rb, nb := utf8.DecodeRuneInString(b[j:])
		if unicode.ToUpper(ra) != unicode.ToUpper(rb) {
			return false
		}
		i += na
		j += nb
	}
	return i == len(a) && j == len(b)
}
