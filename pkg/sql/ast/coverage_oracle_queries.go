// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"bytes"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// DatetimeDifference is Oracle's (lhs - rhs) DAY TO SECOND or YEAR TO MONTH
// expression, with optional precision on the leading and SECOND fields.
type DatetimeDifference struct {
	Difference          Expression
	LeadingPrecision    string
	FractionalPrecision string
	YearToMonth         bool
	Pos                 models.Location
}

func (*DatetimeDifference) expressionNode() {}

// TokenLiteral returns the interval qualifier.
func (d *DatetimeDifference) TokenLiteral() string {
	if d.YearToMonth {
		return "YEAR TO MONTH"
	}
	return "DAY TO SECOND"
}

// Children returns the parenthesized difference's operand.
func (d *DatetimeDifference) Children() []Node {
	return appendExprChild(nil, d.Difference)
}

// SQL renders the expression with uppercase keywords.
func (d *DatetimeDifference) SQL() string { return d.RenderSQL(DDLStyle{}) }

// RenderSQL renders the difference and its interval qualifier.
func (d *DatetimeDifference) RenderSQL(st DDLStyle) string {
	if d == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	d.writeWithStyle(buf, st)
	return buf.String()
}

func (d *DatetimeDifference) writeSQL(buf *bytes.Buffer) {
	if d != nil {
		d.writeWithStyle(buf, DDLStyle{})
	}
}

func (d *DatetimeDifference) writeWithStyle(buf *bytes.Buffer, st DDLStyle) {
	buf.WriteByte('(')
	st.writeExpr(buf, d.Difference)
	buf.WriteString(") ")
	if d.YearToMonth {
		st.writeKw(buf, "YEAR")
		writeDatetimePrecision(buf, d.LeadingPrecision)
		st.writeKw(buf, " TO MONTH")
		return
	}
	st.writeKw(buf, "DAY")
	writeDatetimePrecision(buf, d.LeadingPrecision)
	st.writeKw(buf, " TO SECOND")
	writeDatetimePrecision(buf, d.FractionalPrecision)
}

func writeDatetimePrecision(buf *bytes.Buffer, precision string) {
	if isDecimalDigits(precision) {
		buf.WriteByte('(')
		buf.WriteString(precision)
		buf.WriteByte(')')
	}
}

// NthValueOrigin records the optional FROM FIRST or FROM LAST of NTH_VALUE.
type NthValueOrigin uint8

const (
	NthValueDefault NthValueOrigin = iota
	NthValueFirst
	NthValueLast
)

func (o NthValueOrigin) String() string {
	switch o {
	case NthValueFirst:
		return "FROM FIRST"
	case NthValueLast:
		return "FROM LAST"
	}
	return ""
}
