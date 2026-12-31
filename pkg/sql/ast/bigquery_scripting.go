// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// BigQueryRoutine holds the GoogleSQL clauses of CreateRoutineStatement.
// Expression is the SQL function body or the JavaScript string literal.
// Procedures instead use CreateRoutineStatement.Body.
type BigQueryRoutine struct {
	OrReplace, IfNotExists         bool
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
	if conn := b.RemoteConnection; conn != nil {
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
	}
	if !b.OptionsAfterBody {
		writeTableOptions(buf, b.Options, st)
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
