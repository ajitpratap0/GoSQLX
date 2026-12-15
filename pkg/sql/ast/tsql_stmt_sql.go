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
	text, term := TSQLNested(stmt)
	if text == "" {
		return false
	}
	buf.WriteString(text)
	buf.WriteString(term)
	return true
}

// TSQLNested returns the text of a statement nested in a T-SQL block (the
// body of BEGIN ... END, TRY ... CATCH, IF or WHILE) and the terminator SQL()
// writes after it: ";", "\n;" when the text may end in a line comment, or ""
// after a label. text is "" for a statement that renders to nothing. The
// formatter uses it to lay a block out over several lines with exactly the
// tokens SQL() writes.
func TSQLNested(stmt Statement) (text, term string) {
	text = strings.TrimRight(strings.TrimSpace(stmtSQL(stmt)), "; \t\r\n")
	if text == "" {
		return "", ""
	}
	if isTSQLLabel(stmt) {
		// A label (name:) is not a statement of its own; a ';' after it
		// would be an empty statement.
		return text, ""
	}
	if i := strings.LastIndexByte(text, '\n'); strings.Contains(text[i+1:], "--") {
		// Opaque text may end in a line comment; keep ';' out of it.
		return text, "\n;"
	}
	return text, ";"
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
	for i, stmt := range body {
		buf.WriteByte(' ')
		if !writeTSQLNested(buf, stmt) {
			buf.Truncate(buf.Len() - 1)
			continue
		}
		if open.Has(i) && buf.Len() > 0 && buf.Bytes()[buf.Len()-1] == ';' {
			buf.Truncate(buf.Len() - 1)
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
	buf.WriteString("BEGIN")
	writeTSQLBody(buf, s.Body, &s.Unterminated)
	buf.WriteString(" END")
	return buf.String()
}

// SQL returns the TRY/CATCH pair.
func (s *TryCatchStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString("BEGIN TRY")
	writeTSQLBody(buf, s.Try, &s.TryUnterminated)
	buf.WriteString(" END TRY BEGIN CATCH")
	writeTSQLBody(buf, s.Catch, &s.CatchUnterminated)
	buf.WriteString(" END CATCH")
	return buf.String()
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
