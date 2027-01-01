// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// IndexOperatorClass identifies the operator class for a PostgreSQL key.
// Parameters are supported on CREATE INDEX keys.
type IndexOperatorClass struct {
	Name       string
	Quote      NameQuote
	Dots       NameDots
	Parameters []OptionParam
}

func (o *IndexOperatorClass) TokenLiteral() string { return o.Name }
func (*IndexOperatorClass) Children() []Node       { return nil }

func (o *IndexOperatorClass) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	writeQualifiedNameDots(buf, o.Name, st.nq(o.Quote), o.Dots)
	if len(o.Parameters) > 0 {
		buf.WriteByte('(')
		writeOptionParams(buf, o.Parameters)
		buf.WriteByte(')')
	}
}

// IndexKeyExpression is a partition or inference key with an explicit
// PostgreSQL operator class. Expr can itself carry a COLLATE clause.
type IndexKeyExpression struct {
	Expr          Expression
	OperatorClass *IndexOperatorClass
}

func (*IndexKeyExpression) expressionNode()     {}
func (IndexKeyExpression) TokenLiteral() string { return "index key" }
func (e IndexKeyExpression) Children() []Node {
	var children []Node
	if e.Expr != nil {
		children = append(children, e.Expr)
	}
	if e.OperatorClass != nil {
		children = append(children, e.OperatorClass)
	}
	return children
}

func (e *IndexKeyExpression) SQL() string {
	if e == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	e.writeSQL(buf)
	return buf.String()
}

func (e *IndexKeyExpression) writeSQL(buf *bytes.Buffer) {
	if e != nil {
		writeExpr(buf, e.Expr)
		if e.OperatorClass != nil {
			buf.WriteByte(' ')
			e.OperatorClass.writeSQL(buf, DDLStyle{})
		}
	}
}
