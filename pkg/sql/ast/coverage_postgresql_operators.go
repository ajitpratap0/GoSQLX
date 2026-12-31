// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"bytes"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// PrefixOperatorExpression applies a PostgreSQL operator written before its
// operand. It has the same precedence as the other user-defined operators.
type PrefixOperatorExpression struct {
	Operator string
	Expr     Expression
	Pos      models.Location
}

func (*PrefixOperatorExpression) expressionNode()       {}
func (p PrefixOperatorExpression) TokenLiteral() string { return p.Operator }
func (p PrefixOperatorExpression) Children() []Node {
	if p.Expr == nil {
		return nil
	}
	return []Node{p.Expr}
}

func (p *PrefixOperatorExpression) SQL() string {
	if p == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	p.writeSQL(buf)
	return buf.String()
}

func (p *PrefixOperatorExpression) writeSQL(buf *bytes.Buffer) {
	if p == nil {
		return
	}
	writeOperator(buf, p.Operator)
	buf.WriteByte(' ')
	paren := p.Expr != nil && expressionPrecedence(p.Expr) <= 6 && !parsedOperand(p.Pos.Line != 0, p.Expr)
	if paren {
		buf.WriteByte('(')
	}
	writeExpr(buf, p.Expr)
	if paren {
		buf.WriteByte(')')
	}
}

// postgresSortOperatorText validates the symbolic spelling without
// admitting SQL keyword operators such as AND.
func postgresSortOperatorText(op string) string {
	if dialect.IsPostgreSQLOperatorName(op) || isQualifiedOperator(op) {
		return op
	}
	return ""
}
