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
	Operator  string
	Qualified *CustomBinaryOperator
	Expr      Expression
	Pos       models.Location
}

func (*PrefixOperatorExpression) expressionNode() {}
func (p PrefixOperatorExpression) TokenLiteral() string {
	if p.Qualified != nil {
		return p.Qualified.String()
	}
	return p.Operator
}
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
	if p.Qualified != nil {
		writeQualifiedPostgresOperator(buf, p.Qualified)
	} else {
		writeOperator(buf, p.Operator)
	}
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

// QualifiedSortExpression is an ORDER BY key followed by USING OPERATOR(...).
// It keeps the structured name without increasing the size of ordinary sorts.
type QualifiedSortExpression struct {
	Expr     Expression
	Operator *CustomBinaryOperator
}

func (*QualifiedSortExpression) expressionNode()     {}
func (QualifiedSortExpression) TokenLiteral() string { return "USING OPERATOR" }
func (e QualifiedSortExpression) Children() []Node {
	if e.Expr == nil {
		return nil
	}
	return []Node{e.Expr}
}

func (e *QualifiedSortExpression) SQL() string {
	if e == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	e.writeSQL(buf)
	return buf.String()
}

func (e *QualifiedSortExpression) writeSQL(buf *bytes.Buffer) {
	if e != nil {
		writeExpr(buf, e.Expr)
		if e.Operator != nil {
			buf.WriteString(" USING ")
			writeQualifiedPostgresOperator(buf, e.Operator)
		}
	}
}

func writeQualifiedPostgresOperator(buf *bytes.Buffer, op *CustomBinaryOperator) {
	if customOperatorIsSafe(op) {
		buf.WriteString(op.String())
	} else {
		writeQuotedIdentifier(buf, op.String())
	}
}

// unarySignNeedsSpace keeps a sign separate from a symbolic prefix that
// PostgreSQL's scanner would otherwise join to it as one operator.
func unarySignNeedsSpace(operand Expression) bool {
	switch e := operand.(type) {
	case *PrefixOperatorExpression:
		return e != nil && e.Qualified == nil
	case *UnaryExpression:
		if e != nil {
			switch e.Operator {
			case PGAbs, PGBitwiseNot, PGSquareRoot, PGCubeRoot, PGPrefixFactorial:
				return true
			}
		}
	}
	return false
}
