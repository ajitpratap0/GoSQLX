// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ast

import (
	"bytes"
	"strings"
)

// SQL returns "expr AT TIME ZONE zone".
func (a *AtTimeZoneExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AtTimeZoneExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writePostfixOperand(buf, a.Expr)
	if a.Local {
		buf.WriteString(" AT LOCAL")
		return
	}
	buf.WriteString(" AT TIME ZONE ")
	writePostfixOperand(buf, a.Zone)
}

// SQL returns "expr COLLATE name".
func (c *CollateExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CollateExpression) writeSQL(buf *bytes.Buffer) {
	if c == nil {
		return
	}
	writePostfixOperand(buf, c.Expr)
	buf.WriteString(" COLLATE ")
	if c.Literal {
		writeStringLiteral(buf, c.Collation)
		return
	}
	if c.Schema != "" {
		writeQualifiedName(buf, c.Schema)
		buf.WriteByte('.')
		writeCollationName(buf, c.Collation, c.Quoted)
		return
	}
	name := c.Collation
	if !c.Quoted {
		// A programmatically built dotted name: schema.collation.
		if schema, coll, ok := strings.CutLast(name, "."); ok && schema != "" && coll != "" {
			writeQualifiedName(buf, schema)
			buf.WriteByte('.')
			name = coll
		}
	}
	writeCollationName(buf, name, c.Quoted)
}

// writeCollationName writes a single-part collation name: double-quoted when
// it was quoted in the source (PostgreSQL folds a bare C to c), otherwise
// bare unless it needs quoting.
func writeCollationName(buf *bytes.Buffer, name string, quoted bool) {
	if quoted {
		writeQuotedIdentifier(buf, name)
		return
	}
	writeName(buf, name)
}

// CollationNameSQL returns a single-part collation name as SQL text, quoted
// when quoted is set (see CollateExpression.Quoted) or when the name needs
// quoting.
func CollationNameSQL(name string, quoted bool) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCollationName(buf, name, quoted)
	return buf.String()
}

// writePostfixOperand writes the operand of a postfix operator (AT TIME ZONE,
// COLLATE), which binds tighter than the arithmetic and comparison operators:
// an operand that is itself an infix expression keeps its parentheses so the
// operator still applies to all of it.
func writePostfixOperand(buf *bytes.Buffer, e Expression) {
	switch e.(type) {
	case *BinaryExpression, *BetweenExpression, *InExpression,
		*AnyExpression, *AllExpression, *AnyAllExpression, *TernaryExpression:
		buf.WriteByte('(')
		writeExpr(buf, e)
		buf.WriteByte(')')
	default:
		writeExpr(buf, e)
	}
}

// SQL returns "expr op ANY (array)" for a quantified comparison over an
// array-valued expression.
func (a *AnyAllExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AnyAllExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writeExpr(buf, a.Expr)
	buf.WriteByte(' ')
	writeOperator(buf, a.Operator)
	buf.WriteByte(' ')
	switch {
	case strings.EqualFold(a.Quantifier, "ALL"):
		buf.WriteString("ALL")
	case strings.EqualFold(a.Quantifier, "SOME"):
		buf.WriteString("SOME")
	default:
		buf.WriteString("ANY")
	}
	buf.WriteString(" (")
	if a.Array == nil && len(a.List) > 0 {
		writeExprList(buf, a.List)
	} else if sq, ok := a.Array.(*SubqueryExpression); ok && sq != nil {
		// SOME (SELECT ...): the subquery brings the parentheses.
		writeStmt(buf, sq.Subquery)
	} else {
		writeExpr(buf, a.Array)
	}
	buf.WriteByte(')')
}

// SQL returns "expr IS [NOT] predicate".
func (i *IsPredicateExpression) SQL() string {
	if i == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	i.writeSQL(buf)
	return buf.String()
}

func (i *IsPredicateExpression) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}
	// The operand of IS binds like a comparison: a hand-built infix operand
	// keeps its parentheses, a parsed one already carries its own.
	parens := !parsedOperand(i.Pos.Line != 0, i.Expr) && expressionPrecedence(i.Expr) <= 5
	if parens {
		buf.WriteByte('(')
	}
	writeExpr(buf, i.Expr)
	if parens {
		buf.WriteByte(')')
	}
	if i.Not {
		buf.WriteString(" IS NOT ")
	} else {
		buf.WriteString(" IS ")
	}
	buf.WriteString(i.Predicate)
	if len(i.TypeNames) > 0 {
		if i.TypeBeforeList {
			buf.WriteString(" TYPE")
		}
		buf.WriteString(" (")
		if i.TypeKeyword && !i.TypeBeforeList {
			buf.WriteString("TYPE ")
		}
		writeExprList(buf, i.TypeNames)
		buf.WriteByte(')')
	}
}

// SQL returns "CURRENT OF [GLOBAL] cursor".
func (c *CurrentOfExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CurrentOfExpression) writeSQL(buf *bytes.Buffer) {
	if c == nil {
		return
	}
	buf.WriteString("CURRENT OF ")
	if c.Global {
		buf.WriteString("GLOBAL ")
	}
	if c.Quoted {
		writeQuotedIdentifier(buf, c.Cursor)
	} else {
		writeName(buf, c.Cursor)
	}
}

// SQL returns "cond ? then : else".
func (t *TernaryExpression) SQL() string {
	if t == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	t.writeSQL(buf)
	return buf.String()
}

func (t *TernaryExpression) writeSQL(buf *bytes.Buffer) {
	if t == nil {
		return
	}
	writeExpr(buf, t.Cond)
	buf.WriteString(" ? ")
	writeExpr(buf, t.Then)
	buf.WriteString(" : ")
	writeExpr(buf, t.Else)
}

// inKeywords returns the keyword run that precedes an IN list, with the
// leading space: " IN", " NOT IN", " GLOBAL IN" or " GLOBAL NOT IN".
func inKeywords(global, not bool) string {
	switch {
	case global && not:
		return " GLOBAL NOT IN"
	case global:
		return " GLOBAL IN"
	case not:
		return " NOT IN"
	}
	return " IN"
}

// writeEscape writes the " ESCAPE expr" tail of a LIKE-style pattern match.
func writeEscape(buf *bytes.Buffer, esc Expression) {
	if esc == nil {
		return
	}
	buf.WriteString(" ESCAPE ")
	writeExpr(buf, esc)
}
