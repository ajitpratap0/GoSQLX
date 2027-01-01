// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "bytes"

// ModelMethodCall invokes a Snowflake ML model or class instance method.
type ModelMethodCall struct {
	Model  ObjectName
	Method *FunctionCall
}

func (*ModelMethodCall) expressionNode()      {}
func (*ModelMethodCall) TokenLiteral() string { return "!" }

func (m *ModelMethodCall) Children() []Node {
	if m.Method == nil {
		return []Node{&m.Model}
	}
	return []Node{&m.Model, m.Method}
}

func (m *ModelMethodCall) SQL() string {
	if m == nil {
		return ""
	}
	b := getBuf()
	defer putBuf(b)
	m.writeSQL(b)
	return b.String()
}

// ObjectWildcardExclusion filters the columns of a qualified wildcard in a
// Snowflake object literal, keeping delimiters on each excluded name.
type ObjectWildcardExclusion struct {
	Star          *Identifier
	Columns       []string
	ColumnQuotes  []NameQuote
	Parenthesized bool
}

func (*ObjectWildcardExclusion) expressionNode()      {}
func (*ObjectWildcardExclusion) TokenLiteral() string { return "EXCLUDE" }

func (e *ObjectWildcardExclusion) Children() []Node {
	if e.Star != nil {
		return []Node{e.Star}
	}
	return nil
}

func (e *ObjectWildcardExclusion) SQL() string { return e.RenderSQL(DDLStyle{}) }

func (e *ObjectWildcardExclusion) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeExpr(buf, e.Star)
	st.writeKw(buf, " EXCLUDE ")
	if e.Parenthesized {
		buf.WriteByte('(')
	}
	writeColumnNameListQ(buf, e.Columns, st.nqList(e.ColumnQuotes, len(e.Columns)))
	if e.Parenthesized {
		buf.WriteByte(')')
	}
	return buf.String()
}

func (m *ModelMethodCall) writeSQL(b *bytes.Buffer) {
	writeQualifiedNameDots(b, m.Model.Name, m.Model.Quote, m.Model.NameDots())
	b.WriteByte('!')
	m.Method.writeSQL(b)
}
