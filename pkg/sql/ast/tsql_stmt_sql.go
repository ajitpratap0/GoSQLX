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
	block := lay != nil && isTSQLLaidOut(stmt)
	if block {
		writeTSQLLaidOut(buf, stmt, lay, depth)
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

// isTSQLLaidOut reports whether TSQLBlockLayout lays stmt out over several
// lines: a typed block (see isTSQLBlock), IF chain, WHILE, or CREATE / ALTER
// PROCEDURE or FUNCTION.
func isTSQLLaidOut(stmt Statement) bool {
	switch c := stmt.(type) {
	case *IfStatement:
		return c != nil && c.hasBranch()
	case *WhileStatement:
		return c != nil
	case *CreateRoutineStatement:
		return c != nil
	}
	return isTSQLBlock(stmt)
}

// writeTSQLLaidOut writes the SQL() of a statement isTSQLLaidOut accepts,
// recording its lines at depth in lay unless lay is nil.
func writeTSQLLaidOut(buf *bytes.Buffer, s Statement, lay *tsqlLayout, depth int) {
	if isTSQLBlock(s) {
		writeTSQLBlock(buf, s, lay, depth)
		return
	}
	if r, ok := s.(*CreateRoutineStatement); ok {
		writeTSQLRoutine(buf, r, lay, depth)
		return
	}
	writeTSQLConditional(buf, s, lay, depth)
}

// TSQLBlockLine is one line of the layout of a typed T-SQL block (see
// TSQLBlockLayout).
type TSQLBlockLine struct {
	// Depth is the nesting depth: 0 for the block's own BEGIN and END,
	// one more for each block the line is in.
	Depth int
	// Text is BEGIN, END, BEGIN TRY, END TRY, BEGIN CATCH, END CATCH, an
	// IF, ELSE IF, ELSE or WHILE header with its condition, or the text
	// of a body statement (see TSQLNested).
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

// header records the line of an IF, ELSE IF, ELSE or WHILE header, the text
// from..to of the statement's SQL().
func (l *tsqlLayout) header(depth, from, to int) {
	if l != nil {
		l.lines = append(l.lines, TSQLBlockLine{Depth: depth, from: from, to: to})
	}
}

func (l *tsqlLayout) keyword(depth int, text string) {
	if l != nil {
		l.lines = append(l.lines, TSQLBlockLine{Depth: depth, Text: text})
	}
}

// TSQLBlockLayout returns the SQL() text of a typed T-SQL BEGIN ... END
// block, BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH pair, IF chain,
// WHILE, or procedure or function definition, rendering it once, and the lines of a layout that puts each
// keyword, IF / ELSE IF / ELSE / WHILE header and body statement on its own
// line, nested ones deeper (a BEGIN ... END body at its header's depth):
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
	if !isTSQLLaidOut(s) {
		return stmtSQL(s), nil, false
	}
	lay := tsqlLayout{lines: make([]TSQLBlockLine, 0, tsqlBlockLines(s))}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLLaidOut(buf, s, &lay, 0)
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
	one := func(stmt Statement) {
		if isTSQLLaidOut(stmt) {
			n += tsqlBlockLines(stmt)
		} else {
			n++
		}
	}
	body := func(stmts []Statement) {
		for _, stmt := range stmts {
			one(stmt)
		}
	}
	switch b := s.(type) {
	case *IfStatement:
		for _, branch := range b.Branches {
			if branch != nil {
				n += 3 // the header, and BEGIN ... END when the body is wrapped
				one(branch.Then)
			}
		}
		if b.Else != nil {
			n++
			one(b.Else)
		}
	case *WhileStatement:
		n++
		one(b.Body)
	case *BlockStatement:
		n += 2
		body(b.Body)
	case *TryCatchStatement:
		n += 4
		body(b.Try)
		body(b.Catch)
	case *CreateRoutineStatement:
		n += 2
		body(b.Body)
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

// writeTSQLBodyIn writes the statements of a block or routine body. open
// marks the statements the source did not end with ';'
// (BlockStatement.Unterminated): their ';' is left out. The lines of the
// statements at depth are recorded in lay unless lay is nil.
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
		case isTSQLLaidOut(stmt):
			// Its lines end with its END or its last body, whose
			// terminator is the statement's.
			if isOpen {
				term = ""
			}
			lay.lines[len(lay.lines)-1].Term = term
		default:
			if isOpen {
				term = ""
			}
			lay.lines = append(lay.lines, TSQLBlockLine{Depth: depth, Term: term, from: start, to: textEnd})
		}
	}
}

// tsqlBodyRunsPastBlock reports whether a procedure or trigger body starts
// with a BEGIN ... END block and has a ';' between its statements. The parser
// ends a body written AS BEGIN ... END at that ';', so such a body is written
// AS; BEGIN ... END; ..., which it reads to the end of the batch.
func tsqlBodyRunsPastBlock(body []Statement, open *StatementMarks) bool {
	if len(body) < 2 {
		return false
	}
	if _, ok := body[0].(*BlockStatement); !ok {
		return false
	}
	for i := range len(body) - 1 {
		if !open.Has(i) {
			return true
		}
	}
	return false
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

// writeTSQLConditional writes the SQL() of an IF chain or a WHILE: each
// condition and its body, terminated unless marked unterminated. With lay, it
// records the lines of its layout at depth: each IF, ELSE IF, ELSE or WHILE
// header at depth, a BEGIN ... END body at depth too and any other body one
// deeper.
func writeTSQLConditional(buf *bytes.Buffer, s Statement, lay *tsqlLayout, depth int) {
	switch c := s.(type) {
	case *IfStatement:
		if c == nil || !c.hasBranch() {
			return
		}
		first := true
		for i, branch := range c.Branches {
			if branch == nil {
				continue
			}
			followed := c.Else != nil
			for j := i + 1; !followed && j < len(c.Branches); j++ {
				followed = c.Branches[j] != nil
			}
			if !first {
				buf.WriteByte(' ')
			}
			start := buf.Len()
			if !first {
				buf.WriteString("ELSE ")
			}
			first = false
			buf.WriteString("IF ")
			writeExpr(buf, branch.Condition)
			lay.header(depth, start, buf.Len())
			// A following ELSE must not bind to a nested open IF, whether
			// the branch is that IF or ends in one (IF a WHILE w IF b ...).
			writeTSQLConditionalBody(buf, branch.Then, followed && tsqlEndsInOpenIf(branch.Then), c.Unterminated.Has(i), lay, depth)
		}
		if c.Else != nil {
			buf.WriteByte(' ')
			start := buf.Len()
			buf.WriteString("ELSE")
			lay.header(depth, start, buf.Len())
			writeTSQLConditionalBody(buf, c.Else, false, c.Unterminated.Has(len(c.Branches)), lay, depth)
		}
	case *WhileStatement:
		if c == nil {
			return
		}
		start := buf.Len()
		buf.WriteString("WHILE ")
		writeExpr(buf, c.Condition)
		lay.header(depth, start, buf.Len())
		writeTSQLConditionalBody(buf, c.Body, false, c.BodyUnterminated, lay, depth)
	}
}

// writeTSQLConditionalBody writes the body of an IF branch, ELSE or WHILE
// whose header is at depth, followed by its terminator unless open. wrap
// puts it in BEGIN ... END.
func writeTSQLConditionalBody(buf *bytes.Buffer, body Statement, wrap, open bool, lay *tsqlLayout, depth int) {
	buf.WriteByte(' ')
	if wrap {
		buf.WriteString("BEGIN ")
		lay.keyword(depth, "BEGIN")
		writeTSQLLine(buf, body, false, lay, depth+1)
		buf.WriteString(" END;")
		lay.keyword(depth, "END")
		if lay != nil {
			lay.lines[len(lay.lines)-1].Term = ";"
		}
		return
	}
	bodyDepth := depth + 1
	if isTSQLBlock(body) {
		bodyDepth = depth
	}
	if !writeTSQLLine(buf, body, open, lay, bodyDepth) {
		buf.Truncate(buf.Len() - 1)
	}
}

// writeTSQLLine writes stmt as a statement nested at depth followed by its
// terminator, which is left out when open, recording its lines in lay
// unless lay is nil. It reports whether anything was written.
func writeTSQLLine(buf *bytes.Buffer, stmt Statement, open bool, lay *tsqlLayout, depth int) bool {
	start, term, ok := writeTSQLNestedIn(buf, stmt, lay, depth)
	if !ok {
		return false
	}
	textEnd := buf.Len() - len(term)
	if open {
		if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == ';' {
			buf.Truncate(len(b) - 1)
		}
		term = ""
	}
	switch {
	case lay == nil:
	case isTSQLLaidOut(stmt):
		// Its lines end with its last line.
		lay.lines[len(lay.lines)-1].Term = term
	default:
		lay.lines = append(lay.lines, TSQLBlockLine{Depth: depth, Term: term, from: start, to: textEnd})
	}
	return true
}

// SQL returns an IF chain, iterating flat ELSE IF branches, with each body
// terminated unless Unterminated marks it. An IF without any branch is not
// valid T-SQL and renders as "".
func (s *IfStatement) SQL() string {
	if s == nil || !s.hasBranch() {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLConditional(buf, s, nil, 0)
	return buf.String()
}

// SQL returns a standalone IF branch.
func (s *IfBranch) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("IF ")
	writeExpr(buf, s.Condition)
	writeTSQLConditionalBody(buf, s.Then, false, false, nil, 0)
	return buf.String()
}

// SQL returns the WHILE condition and body, terminated unless
// BodyUnterminated.
func (s *WhileStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLConditional(buf, s, nil, 0)
	return buf.String()
}

// SQL returns DECLARE variables or a named cursor.
func (s *DeclareStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.BigQuery {
		return s.RenderSQL(DDLStyle{})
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
		writeTSQLVariable(buf, v)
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
	writeTSQLVariable(buf, s)
	return buf.String()
}

func writeTSQLVariable(buf *bytes.Buffer, s *VariableDecl) {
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
			for i, name := range s.UpdateOf {
				if i > 0 {
					buf.WriteString(", ")
				}
				writeTSQLCursorName(buf, name)
			}
		}
	}
}

func writeTSQLCursorName(buf *bytes.Buffer, name string) {
	if isVariableName(name) || tsqlCursorQuotedName(name) {
		buf.WriteString(name)
	} else {
		writeQualifiedName(buf, name)
	}
}

// Parser-produced names retain their delimiters for source-faithful rendering.
func tsqlCursorQuotedName(name string) bool {
	if len(name) < 2 {
		return false
	}
	closer := byte('"')
	if name[0] == '[' {
		closer = ']'
	} else if name[0] != '"' {
		return false
	}
	if name[len(name)-1] != closer {
		return false
	}
	for i := 1; i < len(name)-1; i++ {
		if name[i] == closer {
			if i+1 >= len(name)-1 || name[i+1] != closer {
				return false
			}
			i++
		}
	}
	return true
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
	if len(s.Variables) > 0 {
		buf.WriteByte('(')
		buf.WriteString(strings.Join(s.Variables, ", "))
		buf.WriteByte(')')
	} else {
		buf.WriteString(s.Variable)
	}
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
	if lit, ok := s.Message.(*LiteralValue); ok && lit != nil && strings.EqualFold(lit.Type, "STRING") {
		buf := getBuf()
		defer putBuf(buf)
		buf.WriteString("PRINT ")
		lit.writeSQL(buf)
		return buf.String()
	}
	return "PRINT " + exprSQL(s.Message)
}

// SQL returns RETURN with an optional value.
func (s *ReturnStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Query != nil {
		return "RETURN " + stmtSQL(s.Query)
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
