// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// ConflictIndexTerm is a SQLite ON CONFLICT target with an explicit direction.
type ConflictIndexTerm struct {
	Expr       Expression
	Descending bool
}

func (*ConflictIndexTerm) expressionNode()        {}
func (t *ConflictIndexTerm) TokenLiteral() string { return t.Direction() }
func (t *ConflictIndexTerm) Children() []Node {
	return nodifyExpressions([]Expression{t.Expr})
}

func (t *ConflictIndexTerm) Direction() string {
	if t.Descending {
		return "DESC"
	}
	return "ASC"
}

func (t *ConflictIndexTerm) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	t.writeSQL(buf)
	return buf.String()
}

func (t *ConflictIndexTerm) writeSQL(buf *bytes.Buffer) {
	writeColumnRef(buf, t.Expr)
	buf.WriteByte(' ')
	buf.WriteString(t.Direction())
}
