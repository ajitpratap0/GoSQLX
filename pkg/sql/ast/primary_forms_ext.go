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

// StaticMemberExpression is a SQL Server static member of a type, written
// Type::Member or Type::Member(args): geography::Point(1, 2, 4326),
// hierarchyid::GetRoot(), s.MyType::Parse('x'), [s].[T]::Prop. SQL Server
// has no "::" cast: it reads the name before "::" as a type, one-part or
// schema-qualified, so x::int and t.x::varchar(10) are static members too.
// Target is the expression before "::", normally the type name as an
// identifier; Member is the member name and Args its arguments.
type StaticMemberExpression struct {
	Target Expression
	Member string
	Args   []Expression
	Pos    models.Location // Source position of the ::
	// MemberQuote is the delimiter of a delimited member name ('[' for
	// x::[MyType], '"' for x::"MyType"), written back as it was; 0 for a
	// bare name.
	MemberQuote rune
	// Property reports a member written without parentheses (x::int,
	// s.T::Prop); Args is then empty. The zero value is a call.
	Property bool
	// Verbatim reports that Member holds, as written, a PostgreSQL type
	// spelling that releases before v1.19 accepted after "::" and SQL Server
	// rejects (x::double precision, x::character varying(10)). It is written
	// back unchanged, as a property.
	Verbatim bool
	// AsCast renders the expression as CAST(Target AS Member(args)), the
	// form releases before v1.19 wrote for it. Only legacy fingerprints set
	// it, so stored fingerprints of such statements stay identical. Its
	// arguments are then part of the type text and are not visited.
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
		s.writeMember(buf)
		if !s.Property && !s.Verbatim {
			buf.WriteByte('(')
			for i, a := range s.Args {
				if i > 0 {
					buf.WriteByte(',')
				}
				writeExpr(buf, a)
			}
			buf.WriteByte(')')
		}
		buf.WriteByte(')')
		return
	}
	writeExpr(buf, s.Target)
	buf.WriteString("::")
	s.writeMember(buf)
	if !s.Property && !s.Verbatim {
		buf.WriteByte('(')
		writeExprList(buf, s.Args)
		buf.WriteByte(')')
	}
}

// writeMember writes the member name as it was written: delimited when it
// was, the verbatim type spelling, or a bare name.
func (s *StaticMemberExpression) writeMember(buf *bytes.Buffer) {
	switch {
	case s.Verbatim:
		buf.WriteString(s.Member)
	case s.MemberQuote != 0:
		writeDelimitedIdentifier(buf, s.Member, s.MemberQuote)
	default:
		writeSafeIdentifier(buf, s.Member)
	}
}
