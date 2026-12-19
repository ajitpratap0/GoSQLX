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

package ast

import (
	"bytes"
	"strings"
)

// writeTSQLNested writes a nested statement followed by its terminator,
// including opaque leaves. It reports whether anything was written.
func writeTSQLNested(buf *bytes.Buffer, stmt Statement) bool {
	_, _, ok := writeTSQLNestedIn(buf, stmt, nil, 0)
	return ok
}

// TSQLNested returns the text of a statement nested in a T-SQL block (the
// body of BEGIN ... END, TRY ... CATCH, IF or WHILE) and the terminator SQL()
// writes after it: ";", "\n;" when the text may end in a line comment, or ""
// after a label. text is "" for a statement that renders to nothing.
// TSQLBlockLayout lays a whole block out with exactly these texts.
func TSQLNested(stmt Statement) (text, term string) {
	buf := getBuf()
	defer putBuf(buf)
	if !writeTSQLNestedText(buf, stmt, nil, 0) {
		return "", ""
	}
	text = buf.String()
	return text, tsqlNestedTerm(stmt, buf.Bytes())
}

// writeTSQLNestedIn writes stmt as a statement nested in a block body at
// depth: its text (see TSQLNested) followed by its terminator. term is the
// terminator; ok is false when the text is empty, and then nothing is
// written. With lay, the lines of a typed block are recorded at depth.
func writeTSQLNestedIn(buf *bytes.Buffer, stmt Statement, lay *tsqlLayout, depth int) (start int, term string, ok bool) {
	start = buf.Len()
	if !writeTSQLNestedText(buf, stmt, lay, depth) {
		return start, "", false
	}
	term = tsqlNestedTerm(stmt, buf.Bytes()[start:])
	buf.WriteString(term)
	return start, term, true
}

// writeTSQLNestedText writes the text TSQLNested returns for stmt: its SQL()
// without the surrounding whitespace and trailing terminators. It reports
// whether the text is non-empty; nothing is written when it is empty. With
// lay, the lines of a typed block are recorded at depth.
func writeTSQLNestedText(buf *bytes.Buffer, stmt Statement, lay *tsqlLayout, depth int) bool {
	start := buf.Len()
	mark := lay.mark()
	block := lay != nil && isTSQLBlock(stmt)
	if block {
		writeTSQLBlock(buf, stmt, lay, depth)
	} else {
		writeStmt(buf, stmt)
	}
	out := buf.Bytes()[start:]
	text := bytes.TrimRight(bytes.TrimSpace(out), "; \t\r\n")
	if len(text) == 0 {
		buf.Truncate(start)
		lay.truncate(mark)
		return false
	}
	if len(text) != len(out) {
		if block {
			// A block's SQL() starts with BEGIN and ends with END, so
			// this does not happen; if it did, its recorded lines would
			// no longer be the text.
			lay.broken = true
		}
		copy(out, text) // text starts at out[cap(out)-cap(text)]
		buf.Truncate(start + len(text))
	}
	return true
}

// tsqlNestedTerm returns the terminator SQL() writes after text, the text
// of the nested statement stmt.
func tsqlNestedTerm(stmt Statement, text []byte) string {
	if isTSQLLabel(stmt) {
		// A label (name:) is not a statement of its own; a ';' after it
		// would be an empty statement.
		return ""
	}
	if i := bytes.LastIndexByte(text, '\n'); bytes.Contains(text[i+1:], lineCommentStart) {
		// Opaque text may end in a line comment; keep ';' out of it.
		return "\n;"
	}
	return ";"
}

var lineCommentStart = []byte("--")

// isTSQLBlock reports whether stmt is a typed T-SQL BEGIN ... END block or
// TRY ... CATCH pair, the statements TSQLBlockLayout lays out line by line.
func isTSQLBlock(stmt Statement) bool {
	switch b := stmt.(type) {
	case *BlockStatement:
		return b != nil
	case *TryCatchStatement:
		return b != nil
	}
	return false
}

// TSQLBlockLine is one line of the layout of a typed T-SQL block (see
// TSQLBlockLayout).
type TSQLBlockLine struct {
	// Depth is the nesting depth: 0 for the block's own BEGIN and END,
	// one more for each block the line is in.
	Depth int
	// Text is BEGIN, END, BEGIN TRY, END TRY, BEGIN CATCH, END CATCH or
	// the text of a body statement (see TSQLNested).
	Text string
	// Term is the terminator written after Text: the body statement's
	// terminator, or ";" after the END of a nested block, unless the
	// source did not end the statement with ';'.
	Term string

	from, to int // Text is the block's SQL()[from:to] when to > 0
}

// tsqlLayout collects the lines of a block's layout while its SQL() is
// written; a nil *tsqlLayout writes SQL() only.
type tsqlLayout struct {
	lines  []TSQLBlockLine
	broken bool
}

func (l *tsqlLayout) mark() int {
	if l == nil {
		return 0
	}
	return len(l.lines)
}

func (l *tsqlLayout) truncate(mark int) {
	if l != nil {
		l.lines = l.lines[:mark]
	}
}

func (l *tsqlLayout) keyword(depth int, text string) {
	if l != nil {
		l.lines = append(l.lines, TSQLBlockLine{Depth: depth, Text: text})
	}
}

// TSQLBlockLayout returns the SQL() text of a typed T-SQL BEGIN ... END
// block or BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH pair, rendering
// it once, and the lines of a layout that puts each keyword and body
// statement on its own line, nested ones deeper:
//
//	BEGIN                    depth 0
//	UPDATE t SET a = 1  ;    depth 1, term ";"
//	BEGIN                    depth 1
//	SELECT 2  ;              depth 2
//	END  ;                   depth 1
//	END                      depth 0
//
// The texts are those SQL() writes, in the same order; only the whitespace
// between them and the terminator after a nested END may differ. ok is false
// when s is not such a block; the lines are then nil.
func TSQLBlockLayout(s Statement) (sql string, lines []TSQLBlockLine, ok bool) {
	if !isTSQLBlock(s) {
		return stmtSQL(s), nil, false
	}
	lay := tsqlLayout{lines: make([]TSQLBlockLine, 0, tsqlBlockLines(s))}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLBlock(buf, s, &lay, 0)
	sql = buf.String()
	if lay.broken {
		return sql, nil, false
	}
	for i := range lay.lines {
		if l := &lay.lines[i]; l.to > 0 {
			l.Text = sql[l.from:l.to]
		}
	}
	return sql, lay.lines, true
}

// tsqlBlockLines returns at most the number of lines TSQLBlockLayout lays
// block s out in.
func tsqlBlockLines(s Statement) int {
	n := 0
	body := func(stmts []Statement) {
		for _, stmt := range stmts {
			if isTSQLBlock(stmt) {
				n += tsqlBlockLines(stmt)
			} else {
				n++
			}
		}
	}
	switch b := s.(type) {
	case *BlockStatement:
		n += 2
		body(b.Body)
	case *TryCatchStatement:
		n += 4
		body(b.Try)
		body(b.Catch)
	}
	return n
}

// writeTSQLBlock writes the SQL() of a typed block, recording its lines at
// depth in lay unless lay is nil. The END that closes it is recorded as the
// last line.
func writeTSQLBlock(buf *bytes.Buffer, s Statement, lay *tsqlLayout, depth int) {
	switch b := s.(type) {
	case *BlockStatement:
		if b == nil {
			return
		}
		buf.WriteString("BEGIN")
		lay.keyword(depth, "BEGIN")
		writeTSQLBodyIn(buf, b.Body, &b.Unterminated, lay, depth+1)
		buf.WriteString(" END")
		lay.keyword(depth, "END")
	case *TryCatchStatement:
		if b == nil {
			return
		}
		buf.WriteString("BEGIN TRY")
		lay.keyword(depth, "BEGIN TRY")
		writeTSQLBodyIn(buf, b.Try, &b.TryUnterminated, lay, depth+1)
		buf.WriteString(" END TRY BEGIN CATCH")
		lay.keyword(depth, "END TRY")
		lay.keyword(depth, "BEGIN CATCH")
		writeTSQLBodyIn(buf, b.Catch, &b.CatchUnterminated, lay, depth+1)
		buf.WriteString(" END CATCH")
		lay.keyword(depth, "END CATCH")
	}
}

// isTSQLLabel reports whether stmt is a label: a typed LabelStatement, or the
// verbatim utility form of kind LABEL that older ASTs carry inside blocks.
func isTSQLLabel(stmt Statement) bool {
	switch t := stmt.(type) {
	case *LabelStatement:
		return true
	case *UtilityStatement:
		return t != nil && t.Kind == "LABEL"
	}
	return false
}

// writeTSQLBody writes the statements of a block body. open marks the
// statements the source did not end with ';' (BlockStatement.Unterminated):
// their ';' is left out.
func writeTSQLBody(buf *bytes.Buffer, body []Statement, open *StatementMarks) {
	writeTSQLBodyIn(buf, body, open, nil, 0)
}

// writeTSQLBodyIn is writeTSQLBody recording the lines of the statements at
// depth in lay unless lay is nil.
func writeTSQLBodyIn(buf *bytes.Buffer, body []Statement, open *StatementMarks, lay *tsqlLayout, depth int) {
	for i, stmt := range body {
		buf.WriteByte(' ')
		start, term, ok := writeTSQLNestedIn(buf, stmt, lay, depth)
		if !ok {
			buf.Truncate(buf.Len() - 1)
			continue
		}
		textEnd := buf.Len() - len(term)
		isOpen := open.Has(i)
		if isOpen && buf.Len() > 0 && buf.Bytes()[buf.Len()-1] == ';' {
			buf.Truncate(buf.Len() - 1)
		}
		switch {
		case lay == nil:
		case isTSQLBlock(stmt):
			// Its lines end with its END.
			if !isOpen {
				lay.lines[len(lay.lines)-1].Term = ";"
			}
		default:
			if isOpen {
				term = ""
			}
			lay.lines = append(lay.lines, TSQLBlockLine{Depth: depth, Term: term, from: start, to: textEnd})
		}
	}
}

// tsqlEndsInOpenIf reports whether stmt ends in an IF without a final ELSE,
// looking through WHILE bodies and ELSE arms, so that an ELSE written after
// it would bind to that inner IF. It iterates, so deep nesting is safe.
func tsqlEndsInOpenIf(stmt Statement) bool {
	for {
		switch t := stmt.(type) {
		case *IfStatement:
			if t == nil {
				return false
			}
			if t.Else == nil {
				return true
			}
			stmt = t.Else
		case *WhileStatement:
			if t == nil {
				return false
			}
			stmt = t.Body
		default:
			return false
		}
	}
}

// SQL returns BEGIN ... END with terminated body statements.
func (s *BlockStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *BlockStatement) writeSQL(buf *bytes.Buffer) {
	writeTSQLBlock(buf, s, nil, 0)
}

// SQL returns the TRY/CATCH pair.
func (s *TryCatchStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *TryCatchStatement) writeSQL(buf *bytes.Buffer) {
	writeTSQLBlock(buf, s, nil, 0)
}

func writeTSQLIfBranch(buf *bytes.Buffer, branch *IfBranch, followed bool) {
	buf.WriteString("IF ")
	writeExpr(buf, branch.Condition)
	buf.WriteByte(' ')
	// A following outer ELSE must not bind to a nested open IF, whether the
	// branch is that IF or ends in one (IF a WHILE w IF b ... ELSE ...).
	if followed && tsqlEndsInOpenIf(branch.Then) {
		buf.WriteString("BEGIN ")
		writeTSQLNested(buf, branch.Then)
		buf.WriteString(" END;")
	} else {
		writeTSQLNested(buf, branch.Then)
	}
}

// SQL returns an IF chain, iterating flat ELSE IF branches. An IF without
// any branch is not valid T-SQL and renders as "".
func (s *IfStatement) SQL() string {
	if s == nil || !s.hasBranch() {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	first := true
	for i, branch := range s.Branches {
		if branch == nil {
			continue
		}
		if !first {
			buf.WriteString(" ELSE ")
		}
		first = false
		followed := s.Else != nil
		for j := i + 1; !followed && j < len(s.Branches); j++ {
			followed = s.Branches[j] != nil
		}
		writeTSQLIfBranch(buf, branch, followed)
	}
	if s.Else != nil {
		if !first {
			buf.WriteString(" ELSE ")
		}
		writeTSQLNested(buf, s.Else)
	}
	return buf.String()
}

// SQL returns a standalone IF branch.
func (s *IfBranch) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLIfBranch(buf, s, false)
	return buf.String()
}

// SQL returns the WHILE condition and terminated body.
func (s *WhileStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("WHILE ")
	writeExpr(buf, s.Condition)
	buf.WriteByte(' ')
	writeTSQLNested(buf, s.Body)
	return buf.String()
}

// SQL returns DECLARE variables or a named cursor.
func (s *DeclareStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Cursor != nil {
		return "DECLARE " + s.Cursor.SQL()
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("DECLARE ")
	first := true
	for _, v := range s.Vars {
		if v == nil {
			continue
		}
		if !first {
			buf.WriteString(", ")
		}
		first = false
		buf.WriteString(v.SQL())
	}
	return buf.String()
}

// SQL returns a scalar, table, or cursor variable declaration.
func (s *VariableDecl) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString(s.Name)
	switch {
	case s.IsCursor:
		buf.WriteString(" CURSOR")
	case s.TableDef != "":
		buf.WriteString(" TABLE ")
		table := strings.TrimSpace(s.TableDef)
		if strings.HasPrefix(table, "(") {
			buf.WriteString(table)
		} else {
			buf.WriteByte('(')
			buf.WriteString(table)
			buf.WriteByte(')')
		}
	case s.DataType != "":
		buf.WriteByte(' ')
		buf.WriteString(s.DataType)
	}
	if s.Default != nil {
		buf.WriteString(" = ")
		writeExpr(buf, s.Default)
	}
	return buf.String()
}

func writeTSQLCursor(buf *bytes.Buffer, s *CursorDecl, named bool) {
	if s == nil {
		return
	}
	if named && s.Name != "" {
		writeTSQLCursorName(buf, s.Name)
		buf.WriteByte(' ')
	}
	iso := false
	hasReadOnly := false
	for _, option := range s.Options {
		if strings.EqualFold(option, "INSENSITIVE") {
			iso = true
		}
		if strings.EqualFold(option, "READ_ONLY") {
			hasReadOnly = true
		}
	}
	// ISO INSENSITIVE and SCROLL precede CURSOR in their source order.
	for _, option := range s.Options {
		if iso && (strings.EqualFold(option, "INSENSITIVE") || strings.EqualFold(option, "SCROLL")) {
			buf.WriteString(option)
			buf.WriteByte(' ')
		}
	}
	buf.WriteString("CURSOR")
	readOnlyPending := s.ReadOnly && named && !iso && !hasReadOnly
	for _, option := range s.Options {
		if !iso || (!strings.EqualFold(option, "INSENSITIVE") && !strings.EqualFold(option, "SCROLL")) {
			// In extended declarations READ_ONLY precedes TYPE_WARNING.
			if readOnlyPending && strings.EqualFold(option, "TYPE_WARNING") {
				buf.WriteString(" READ_ONLY")
				readOnlyPending = false
			}
			buf.WriteByte(' ')
			buf.WriteString(option)
		}
	}
	if readOnlyPending {
		buf.WriteString(" READ_ONLY")
	}
	if s.Query != nil {
		buf.WriteString(" FOR ")
		writeStmt(buf, s.Query)
	}
	if s.ReadOnly {
		if !named {
			buf.WriteString(" FOR READ ONLY")
		} else if iso {
			buf.WriteString(" FOR READ_ONLY")
		}
	}
	if s.ForUpdate {
		buf.WriteString(" FOR UPDATE")
		if len(s.UpdateOf) > 0 {
			buf.WriteString(" OF ")
			writeColumnNameList(buf, s.UpdateOf)
		}
	}
}

func writeTSQLCursorName(buf *bytes.Buffer, name string) {
	if isVariableName(name) {
		buf.WriteString(name)
	} else {
		writeQualifiedName(buf, name)
	}
}

// SQL returns a cursor declaration, including its name when present.
func (s *CursorDecl) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLCursor(buf, s, true)
	return buf.String()
}

// SQL returns SET with its assignment operator or cursor expression.
func (s *SetVariableStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("SET ")
	buf.WriteString(s.Variable)
	buf.WriteByte(' ')
	if s.Operator == "" {
		buf.WriteByte('=')
	} else {
		buf.WriteString(s.Operator)
	}
	buf.WriteByte(' ')
	if s.Cursor != nil {
		writeTSQLCursor(buf, s.Cursor, false)
	} else {
		writeExpr(buf, s.Value)
	}
	return buf.String()
}

// SQL returns PRINT and its message.
func (s *PrintStatement) SQL() string {
	if s == nil {
		return ""
	}
	return "PRINT " + exprSQL(s.Message)
}

// SQL returns RETURN with an optional value.
func (s *ReturnStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Value == nil {
		return "RETURN"
	}
	return "RETURN " + exprSQL(s.Value)
}

// SQL returns THROW, or bare THROW for a rethrow.
func (s *ThrowStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Number == nil && s.Message == nil && s.State == nil {
		return "THROW"
	}
	return "THROW " + exprSQL(s.Number) + ", " + exprSQL(s.Message) + ", " + exprSQL(s.State)
}

// SQL returns RAISERROR and its optional arguments and options.
func (s *RaiserrorStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("RAISERROR (")
	writeExpr(buf, s.Message)
	buf.WriteString(", ")
	writeExpr(buf, s.Severity)
	buf.WriteString(", ")
	writeExpr(buf, s.State)
	for _, arg := range s.Args {
		buf.WriteString(", ")
		writeExpr(buf, arg)
	}
	buf.WriteByte(')')
	if len(s.Options) > 0 {
		buf.WriteString(" WITH ")
		buf.WriteString(strings.Join(s.Options, ", "))
	}
	return buf.String()
}

// SQL returns WAITFOR DELAY or WAITFOR TIME.
func (s *WaitForStatement) SQL() string {
	if s == nil {
		return ""
	}
	return "WAITFOR " + s.Kind + " " + exprSQL(s.Value)
}

// hasBranch reports whether the IF has at least one non-nil branch.
func (s *IfStatement) hasBranch() bool {
	for _, b := range s.Branches {
		if b != nil {
			return true
		}
	}
	return false
}
