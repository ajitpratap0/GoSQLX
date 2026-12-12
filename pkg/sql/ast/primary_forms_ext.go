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

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ODBCEscape is an ODBC escape sequence written in braces, as MySQL and
// MariaDB accept it:
//
//	{d '2024-01-01'}     date literal
//	{t '10:00:00'}       time literal
//	{ts '2024-01-01 10:00:00'}   timestamp literal
//	{fn NOW()}           scalar function call
//
// Kind is the introducing word in lower case (d, t, ts or fn). For the
// literal kinds Expr is the string literal; for fn it is the function call.
type ODBCEscape struct {
	Kind string
	Expr Expression
	Pos  models.Location // Source position of the opening brace
}

func (o *ODBCEscape) expressionNode()     {}
func (o ODBCEscape) TokenLiteral() string { return "{" }

// Children returns the escaped expression.
func (o ODBCEscape) Children() []Node {
	if o.Expr == nil {
		return nil
	}
	return []Node{o.Expr}
}

var odbcEscapeKinds = []string{"d", "t", "ts", "fn"}

// ODBCEscapeKindText returns s when it is an ODBC escape kind the parser
// produces (d, t, ts or fn; any case) and "" otherwise.
func ODBCEscapeKindText(s string) string { return keywordOneOf(s, odbcEscapeKinds) }

// SQL returns the escape sequence, e.g. "{d '2024-01-01'}".
func (o *ODBCEscape) SQL() string {
	if o == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	o.writeSQL(buf)
	return buf.String()
}

func (o *ODBCEscape) writeSQL(buf *bytes.Buffer) {
	if o == nil {
		return
	}
	buf.WriteByte('{')
	buf.WriteString(strings.ToLower(ODBCEscapeKindText(o.Kind)))
	buf.WriteByte(' ')
	writeExpr(buf, o.Expr)
	buf.WriteByte('}')
}

// JSONPredicate is the right-hand side of the SQL/JSON predicate
// "expr IS [NOT] JSON [options]" (Oracle, PostgreSQL 16+). It appears as the
// Right operand of a BinaryExpression whose operator is IS or IS NOT.
//
// Options holds the words after JSON, upper-cased, each one of
// JSONPredicateOptionText: VALUE, ARRAY, OBJECT, SCALAR, STRICT, LAX,
// FORMAT JSON, ALLOW SCALARS, DISALLOW SCALARS, WITH UNIQUE KEYS and
// WITHOUT UNIQUE KEYS, in source order.
type JSONPredicate struct {
	Options []string
	Pos     models.Location // Source position of the JSON keyword
}

func (j *JSONPredicate) expressionNode()     {}
func (j JSONPredicate) TokenLiteral() string { return "JSON" }
func (j JSONPredicate) Children() []Node     { return nil }

var jsonPredicateOptions = []string{
	"VALUE", "ARRAY", "OBJECT", "SCALAR", "STRICT", "LAX", "FORMAT JSON",
	"ALLOW SCALARS", "DISALLOW SCALARS",
	"WITH UNIQUE KEYS", "WITHOUT UNIQUE KEYS", "WITH UNIQUE", "WITHOUT UNIQUE",
}

// JSONPredicateOptionText returns s when it is an option the parser produces
// for a JSONPredicate (any case) and "" otherwise.
func JSONPredicateOptionText(s string) string { return keywordOneOf(s, jsonPredicateOptions) }

// SQL returns "JSON" followed by the options.
func (j *JSONPredicate) SQL() string {
	if j == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	j.writeSQL(buf)
	return buf.String()
}

func (j *JSONPredicate) writeSQL(buf *bytes.Buffer) {
	if j == nil {
		return
	}
	buf.WriteString("JSON")
	for _, o := range j.Options {
		if t := JSONPredicateOptionText(o); t != "" {
			buf.WriteByte(' ')
			buf.WriteString(strings.ToUpper(t))
		}
	}
}

// StaticMemberExpression is a SQL Server static member call on a type:
// geography::Point(1, 2, 4326), hierarchyid::GetRoot(). Target is the type
// name written as an identifier (possibly schema-qualified) and Member the
// method name; Args are its arguments.
type StaticMemberExpression struct {
	Target Expression
	Member string
	Args   []Expression
	Pos    models.Location // Source position of the ::
	// AsCast renders the call as CAST(Target AS Member(args)), the form
	// releases before v1.19 wrote for it. Only legacy fingerprints set it, so
	// stored fingerprints of such statements stay identical. Its arguments
	// are then part of the type text and are not visited.
	AsCast bool
}

func (s *StaticMemberExpression) expressionNode()     {}
func (s StaticMemberExpression) TokenLiteral() string { return "::" }

// Children returns the target and the arguments.
func (s StaticMemberExpression) Children() []Node {
	if s.AsCast {
		return nil
	}
	nodes := make([]Node, 0, 1+len(s.Args))
	if s.Target != nil {
		nodes = append(nodes, s.Target)
	}
	for _, a := range s.Args {
		if a != nil {
			nodes = append(nodes, a)
		}
	}
	return nodes
}

// SQL returns "Target::Member(args)".
func (s *StaticMemberExpression) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *StaticMemberExpression) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	if s.AsCast {
		buf.WriteString("CAST(")
		writeExpr(buf, s.Target)
		buf.WriteString(" AS ")
		writeSafeIdentifier(buf, s.Member)
		buf.WriteByte('(')
		for i, a := range s.Args {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeExpr(buf, a)
		}
		buf.WriteString("))")
		return
	}
	writeExpr(buf, s.Target)
	buf.WriteString("::")
	writeSafeIdentifier(buf, s.Member)
	buf.WriteByte('(')
	writeExprList(buf, s.Args)
	buf.WriteByte(')')
}
