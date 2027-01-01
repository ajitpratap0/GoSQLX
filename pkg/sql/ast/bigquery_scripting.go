// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// BigQueryRoutine holds the GoogleSQL clauses of CreateRoutineStatement.
// Expression is the SQL function body or the JavaScript string literal.
// Procedures instead use CreateRoutineStatement.Body.
type BigQueryRoutine struct {
	OrReplace, IfNotExists bool
	// RemoteConnection is the connection of REMOTE WITH CONNECTION or, when
	// Language is python, of WITH CONNECTION.
	RemoteConnection               *ObjectName
	Temporary                      string // TEMP or TEMPORARY
	Returns, Determinism, Language string
	Options                        []TableOption
	OptionsAfterBody               bool
	Expression                     Expression
}

func (s *CreateRoutineStatement) RenderSQL(st DDLStyle) string {
	if s == nil || s.BigQuery == nil {
		return s.SQL()
	}
	b := s.BigQuery
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "CREATE ")
	if b.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	if b.Temporary != "" {
		st.writeKw(buf, b.Temporary+" ")
	}
	st.writeKw(buf, s.Kind+" ")
	if b.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	writeQualifiedNameDots(buf, s.Name.Name, st.nq(s.Name.Quote), s.Name.NameDots())
	buf.WriteByte('(')
	for i, param := range s.Params {
		if i > 0 {
			buf.WriteString(", ")
		}
		param.writeSQL(buf)
	}
	buf.WriteByte(')')
	if b.Returns != "" {
		st.writeKw(buf, " RETURNS ")
		writeDataType(buf, b.Returns)
	}
	if conn := b.RemoteConnection; conn != nil && b.Language == "" {
		st.writeKw(buf, " REMOTE WITH CONNECTION ")
		writeQualifiedNameDots(buf, conn.Name, st.nq(conn.Quote), conn.NameDots())
		writeTableOptions(buf, b.Options, st)
		return buf.String()
	}
	if b.Determinism != "" {
		st.writeKw(buf, " "+b.Determinism)
	}
	if b.Language != "" {
		st.writeKw(buf, " LANGUAGE ")
		buf.WriteString(b.Language)
		if conn := b.RemoteConnection; conn != nil {
			st.writeKw(buf, " WITH CONNECTION ")
			writeQualifiedNameDots(buf, conn.Name, st.nq(conn.Quote), conn.NameDots())
		}
	}
	if !b.OptionsAfterBody {
		writeTableOptions(buf, b.Options, st)
	}
	if s.Kind == "PROCEDURE" {
		for _, child := range s.Body {
			buf.WriteString(st.sep())
			st.writeStmt(buf, child)
		}
		return buf.String()
	}
	st.writeKw(buf, " AS ")
	if b.Language == "" {
		buf.WriteByte('(')
	}
	st.writeExpr(buf, b.Expression)
	if b.Language == "" {
		buf.WriteByte(')')
	}
	if b.OptionsAfterBody {
		writeTableOptions(buf, b.Options, st)
	}
	return buf.String()
}

func (s *DeclareStatement) RenderSQL(st DDLStyle) string {
	if s == nil || !s.BigQuery {
		return s.SQL()
	}
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "DECLARE ")
	for i, v := range s.Vars {
		if i > 0 {
			buf.WriteString(", ")
		}
		buf.WriteString(v.Name)
		if v.DataType != "" {
			buf.WriteByte(' ')
			writeDataType(buf, v.DataType)
		}
		if v.Default != nil {
			st.writeKw(buf, " DEFAULT ")
			st.writeExpr(buf, v.Default)
		}
	}
	return buf.String()
}

// RenderSQL renders GoogleSQL from its operands and statement lists. Other
// ProcedureStatements are analysis trees for a retained source range.
func (s *ProcedureStatement) RenderSQL(st DDLStyle) string {
	if s == nil || !s.BigQuery {
		return s.SQL()
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeBigQueryBlock(buf, st, 0)
	return buf.String()
}

func (s *ProcedureStatement) writeBigQueryBlock(buf *bytes.Buffer, st DDLStyle, depth int) {
	if s.Label != "" {
		buf.WriteString(s.Label)
		buf.WriteString(": ")
	}
	switch s.Kind {
	case "RAISE", "ASSERT":
		st.writeKw(buf, s.Kind)
		for i, e := range s.Exprs {
			switch {
			case s.Kind == "RAISE":
				st.writeKw(buf, " USING MESSAGE = ")
			case i > 0:
				st.writeKw(buf, " AS ")
			default:
				buf.WriteByte(' ')
			}
			st.writeExpr(buf, e)
		}
		return
	case "CASE":
		st.writeKw(buf, "CASE")
		if len(s.Exprs) != 0 {
			buf.WriteByte(' ')
			st.writeExpr(buf, s.Exprs[0])
		}
	}
	for i, part := range s.Parts {
		if i > 0 || s.Kind == "CASE" {
			scriptSeparator(buf, st, depth)
		}
		st.writeKw(buf, part.Word)
		if part.Condition != nil {
			buf.WriteByte(' ')
			st.writeExpr(buf, part.Condition)
		}
		switch part.Word {
		case "IF", "ELSEIF", "WHEN":
			st.writeKw(buf, " THEN")
		case "EXCEPTION":
			st.writeKw(buf, " WHEN ERROR THEN")
		case "WHILE":
			st.writeKw(buf, " DO")
		case "FOR":
			buf.WriteByte(' ')
			if len(s.Names) > 0 {
				buf.WriteString(s.Names[0])
			}
			st.writeKw(buf, " IN (")
			st.writeStmt(buf, s.Query)
			st.writeKw(buf, ") DO")
		}
		for _, child := range part.Statements {
			scriptSeparator(buf, st, depth+1)
			if block, ok := child.(*ProcedureStatement); ok && block.BigQuery {
				block.writeBigQueryBlock(buf, st, depth+1)
			} else {
				st.writeStmt(buf, child)
			}
			buf.WriteByte(';')
		}
	}
	scriptSeparator(buf, st, depth)
	st.writeKw(buf, "END")
	if s.Kind != "BEGIN" {
		st.writeKw(buf, " "+s.Kind)
	}
	if s.EndLabel != "" {
		buf.WriteByte(' ')
		buf.WriteString(s.EndLabel)
	}
}

func scriptSeparator(buf *bytes.Buffer, st DDLStyle, depth int) {
	buf.WriteString(st.sep())
	if st.ClauseSep == "\n" {
		for range depth {
			buf.WriteString("  ")
		}
	}
}
