// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// TableQuery is the TABLE name query, with its optional query tail.
type TableQuery struct {
	Table      ObjectName
	Tail       *QueryTail
	Parens     int32
	Standalone bool
}

func (q *TableQuery) statementNode()       {}
func (q *TableQuery) queryExpressionNode() {}
func (q TableQuery) TokenLiteral() string  { return "TABLE" }
func (q *TableQuery) Children() []Node {
	nodes := []Node{&q.Table}
	if q.Tail != nil {
		nodes = append(nodes, q.Tail)
	}
	return nodes
}

func (q *TableQuery) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	q.writeSQL(buf)
	return buf.String()
}

func (q *TableQuery) writeSQL(buf *bytes.Buffer) {
	for i := q.Parens; i > 0; i-- {
		buf.WriteByte('(')
	}
	buf.WriteString("TABLE ")
	writeQualifiedNameDots(buf, q.Table.Name, q.Table.Quote, q.Table.NameDots())
	writeQueryTail(buf, q.Tail)
	for i := q.Parens; i > 0; i-- {
		buf.WriteByte(')')
	}
}

// ParenthesizedQuery is a whole query in parentheses with its own outer
// query tail, such as (A UNION B ORDER BY 1 LIMIT 3) ORDER BY 2.
type ParenthesizedQuery struct {
	Body        Statement
	Tail        *QueryTail
	OuterParens int32
}

func (q *ParenthesizedQuery) statementNode()       {}
func (q *ParenthesizedQuery) queryExpressionNode() {}
func (q ParenthesizedQuery) TokenLiteral() string  { return "(" }
func (q *ParenthesizedQuery) Children() []Node {
	var nodes []Node
	if q.Body != nil {
		nodes = append(nodes, q.Body)
	}
	if q.Tail != nil {
		nodes = append(nodes, q.Tail)
	}
	return nodes
}

func (q *ParenthesizedQuery) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	q.writeSQL(buf)
	return buf.String()
}

func (q *ParenthesizedQuery) writeSQL(buf *bytes.Buffer) {
	for i := q.OuterParens; i >= 0; i-- {
		buf.WriteByte('(')
	}
	writeStmt(buf, q.Body)
	buf.WriteByte(')')
	writeQueryTail(buf, q.Tail)
	for i := q.OuterParens; i > 0; i-- {
		buf.WriteByte(')')
	}
}
