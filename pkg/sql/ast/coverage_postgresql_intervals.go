// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"bytes"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// IntervalField identifies a field in a PostgreSQL interval qualifier.
type IntervalField uint8

const (
	IntervalNoField IntervalField = iota
	IntervalYear
	IntervalMonth
	IntervalDay
	IntervalHour
	IntervalMinute
	IntervalSecond
)

func (f IntervalField) String() string {
	switch f {
	case IntervalYear:
		return "YEAR"
	case IntervalMonth:
		return "MONTH"
	case IntervalDay:
		return "DAY"
	case IntervalHour:
		return "HOUR"
	case IntervalMinute:
		return "MINUTE"
	case IntervalSecond:
		return "SECOND"
	}
	return ""
}

// IntervalTypeModifier is the field range, and optional fractional-second
// precision, in a type such as INTERVAL DAY TO SECOND(3).
type IntervalTypeModifier struct {
	From      IntervalField
	To        IntervalField
	Precision string
}

func (m *IntervalTypeModifier) TokenLiteral() string { return m.From.String() }
func (*IntervalTypeModifier) Children() []Node       { return nil }

func (m IntervalTypeModifier) Fields() string {
	from := m.From.String()
	if to := m.To.String(); to != "" {
		return from + " TO " + to
	}
	return from
}

func (m *IntervalTypeModifier) writeSQL(buf *bytes.Buffer) {
	if m == nil || m.From == IntervalNoField {
		return
	}
	buf.WriteByte(' ')
	fields := m.Fields()
	buf.WriteString(fields)
	writeIntervalSecondPrecision(buf, fields, m.Precision)
}

func writeIntervalSecondPrecision(buf *bytes.Buffer, qualifier, precision string) {
	if precision != "" && (qualifier == "SECOND" || intervalEndsInSecond(qualifier)) && isDigits(precision) {
		buf.WriteByte('(')
		buf.WriteString(precision)
		buf.WriteByte(')')
	}
}

func intervalEndsInSecond(qualifier string) bool {
	switch qualifier {
	case "DAY TO SECOND", "HOUR TO SECOND", "MINUTE TO SECOND":
		return true
	}
	return false
}

// CollationForExpression is the special SQL expression COLLATION FOR (expr).
type CollationForExpression struct {
	Expr Expression
	Pos  models.Location
}

func (*CollationForExpression) expressionNode()     {}
func (CollationForExpression) TokenLiteral() string { return "COLLATION FOR" }
func (c CollationForExpression) Children() []Node {
	if c.Expr == nil {
		return nil
	}
	return []Node{c.Expr}
}

func (c *CollationForExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CollationForExpression) writeSQL(buf *bytes.Buffer) {
	if c != nil {
		buf.WriteString("COLLATION FOR (")
		writeExpr(buf, c.Expr)
		buf.WriteByte(')')
	}
}
