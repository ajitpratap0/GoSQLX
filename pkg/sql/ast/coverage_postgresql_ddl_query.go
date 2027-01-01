// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// PreparedExecuteStatement invokes a named PostgreSQL prepared statement
// as the query source of CREATE TABLE AS or the subject of EXPLAIN.
type PreparedExecuteStatement struct {
	Name *Ident
	Args []Expression
}

func (*PreparedExecuteStatement) statementNode()      {}
func (PreparedExecuteStatement) TokenLiteral() string { return "EXECUTE" }
func (e PreparedExecuteStatement) Children() []Node {
	children := make([]Node, 0, len(e.Args)+1)
	if e.Name != nil {
		children = append(children, e.Name)
	}
	return appendExprChildren(children, e.Args)
}

func (e *PreparedExecuteStatement) SQL() string { return e.RenderSQL(DDLStyle{}) }

func (e *PreparedExecuteStatement) RenderSQL(st DDLStyle) string {
	if e == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "EXECUTE ")
	if e.Name != nil {
		writeTableAliasQ(buf, e.Name.Name, st.nq(e.Name.Quote))
	}
	if len(e.Args) > 0 {
		buf.WriteByte('(')
		st.writeExprList(buf, e.Args)
		buf.WriteByte(')')
	}
	return buf.String()
}

// ExplainOption holds a PostgreSQL EXPLAIN option and its optional argument.
// The argument is one keyword, number, or string literal.
type ExplainOption struct {
	Name      string
	Value     string
	ValueKind TableOptionValueKind
}

func (o *ExplainOption) TokenLiteral() string { return o.Name }
func (*ExplainOption) Children() []Node       { return nil }

// ExplainOptions records either a parenthesized list or the older
// ANALYZE VERBOSE spelling.
type ExplainOptions struct {
	Items         []ExplainOption
	Parenthesized bool
}

func (o *ExplainOptions) SQL(kw func(string) string) string {
	if o == nil || len(o.Items) == 0 {
		return ""
	}
	st := DDLStyle{Keyword: kw}
	buf := getBuf()
	defer putBuf(buf)
	if o.Parenthesized {
		buf.WriteByte('(')
	}
	for i, item := range o.Items {
		if i > 0 {
			if o.Parenthesized {
				buf.WriteByte(',')
			}
			buf.WriteByte(' ')
		}
		if isShowWord(item.Name) {
			st.writeKw(buf, item.Name)
		}
		if item.Value != "" || item.ValueKind == TableOptionString {
			buf.WriteByte(' ')
			if item.ValueKind == TableOptionWord && isShowWord(item.Value) {
				st.writeKw(buf, item.Value)
			} else {
				writeOptionValueKind(buf, item.Value, item.ValueKind)
			}
		}
	}
	if o.Parenthesized {
		buf.WriteByte(')')
	}
	return buf.String()
}

func writePostgresViewAccessMethod(buf *bytes.Buffer, method *Ident, st DDLStyle) {
	st.writeKw(buf, " USING ")
	writeTableAliasQ(buf, method.Name, st.nq(method.Quote))
}
