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

import "bytes"

// PartitionRange holds a partition number or an inclusive range in TRUNCATE.
type PartitionRange struct{ Start, End *LiteralValue }

// XMLNamespace has an empty prefix for DEFAULT.
type XMLNamespace struct {
	URI         Expression
	Prefix      string
	PrefixQuote NameQuote
}

// WithPrefix is the part of a SQL Server WITH clause that precedes the CTEs:
// XMLNAMESPACES (...) or CHANGE_TRACKING_CONTEXT (...), never both.
type WithPrefix struct {
	XMLNamespaces         []XMLNamespace
	ChangeTrackingContext Expression
}

// SQLServerPrefix renders the part of WITH preceding any CTEs.
func (w *WithClause) SQLServerPrefix(kw func(string) string) string {
	if w.Prefix == nil {
		return ""
	}
	if kw == nil {
		kw = func(s string) string { return s }
	}
	b := getBuf()
	defer putBuf(b)
	if w.Prefix.ChangeTrackingContext != nil {
		b.WriteString(kw("CHANGE_TRACKING_CONTEXT ("))
		writeExpr(b, w.Prefix.ChangeTrackingContext)
	} else {
		b.WriteString(kw("XMLNAMESPACES ("))
		for i, n := range w.Prefix.XMLNamespaces {
			if i > 0 {
				b.WriteString(", ")
			}
			if n.Prefix == "" {
				b.WriteString(kw("DEFAULT "))
			}
			writeExpr(b, n.URI)
			if n.Prefix != "" {
				b.WriteString(kw(" AS "))
				writeNameQ(b, n.Prefix, n.PrefixQuote)
			}
		}
	}
	b.WriteByte(')')
	if len(w.CTEs) > 0 {
		b.WriteString(", ")
	}
	return b.String()
}

// WriteExpression is the .WRITE suffix of a SQL Server UPDATE assignment.
type WriteExpression struct{ Data, Offset, Length Expression }

func (*WriteExpression) expressionNode()      {}
func (*WriteExpression) TokenLiteral() string { return "WRITE" }
func (w *WriteExpression) Children() []Node   { return []Node{w.Data, w.Offset, w.Length} }
func (w *WriteExpression) SQL() string {
	b := getBuf()
	defer putBuf(b)
	w.writeSQL(b)
	return b.String()
}
func (w *WriteExpression) writeSQL(b *bytes.Buffer) {
	b.WriteString(".WRITE(")
	writeExprList(b, []Expression{w.Data, w.Offset, w.Length})
	b.WriteByte(')')
}

// OpenXMLColumn declares one output name, its SQL type and optional XPath.
type OpenXMLColumn struct {
	Name    *Identifier
	Type    string
	Pattern Expression
}

func writeOpenXML(b *bytes.Buffer, cols []OpenXMLColumn) {
	b.WriteString(" WITH (")
	for i, c := range cols {
		if i > 0 {
			b.WriteString(", ")
		}
		c.Name.writeSQL(b)
		b.WriteByte(' ')
		writeDataType(b, c.Type)
		if c.Pattern != nil {
			b.WriteByte(' ')
			writeExpr(b, c.Pattern)
		}
	}
	b.WriteByte(')')
}

// SymmetricKeyStatement represents CREATE, OPEN or CLOSE SYMMETRIC KEY.
type SymmetricKeyStatement struct {
	Action     string
	Name       Identifier
	Owner      Expression // optional AUTHORIZATION on CREATE
	Password   Expression // password literal for PASSWORD or WITH PASSWORD
	Algorithm  string
	Protection string
	Protector  Identifier // certificate or key name
}

func (*SymmetricKeyStatement) statementNode()         {}
func (s *SymmetricKeyStatement) TokenLiteral() string { return s.Action }
func (s *SymmetricKeyStatement) Children() []Node {
	out := []Node{&s.Name}
	if s.Owner != nil {
		out = append(out, s.Owner)
	}
	if s.Protector.Name != "" {
		out = append(out, &s.Protector)
	}
	if s.Password != nil {
		out = append(out, s.Password)
	}
	return out
}
func (s *SymmetricKeyStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *SymmetricKeyStatement) RenderSQL(st DDLStyle) string {
	b := getBuf()
	defer putBuf(b)
	st.writeKw(b, keywordOneOf(s.Action, []string{"CREATE", "OPEN", "CLOSE"})+" SYMMETRIC KEY ")
	st.writeExpr(b, &s.Name)
	switch s.Action {
	case "CREATE":
		if s.Owner != nil {
			st.writeKw(b, " AUTHORIZATION ")
			st.writeExpr(b, s.Owner)
		}
		st.writeKw(b, " WITH ALGORITHM = ")
		writeNameQ(b, s.Algorithm, 0)
		st.writeKw(b, " ENCRYPTION BY ")
	case "OPEN":
		st.writeKw(b, " DECRYPTION BY ")
	case "CLOSE":
		return b.String()
	}
	st.writeKw(b, keywordOneOf(s.Protection, []string{"CERTIFICATE", "ASYMMETRIC KEY", "SYMMETRIC KEY", "PASSWORD"}))
	if s.Protection == "PASSWORD" {
		b.WriteString(" = ")
		st.writeExpr(b, s.Password)
		return b.String()
	}
	b.WriteByte(' ')
	st.writeExpr(b, &s.Protector)
	if s.Password != nil {
		st.writeKw(b, " WITH PASSWORD = ")
		st.writeExpr(b, s.Password)
	}
	return b.String()
}

// SendStatement sends a Service Broker message to a conversation.
type SendStatement struct{ Conversation, MessageType, Body Expression }

func (*SendStatement) statementNode()       {}
func (*SendStatement) TokenLiteral() string { return "SEND" }
func (s *SendStatement) Children() []Node {
	out := []Node{s.Conversation}
	if s.MessageType != nil {
		out = append(out, s.MessageType)
	}
	if s.Body != nil {
		out = append(out, s.Body)
	}
	return out
}
func (s *SendStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *SendStatement) RenderSQL(st DDLStyle) string {
	b := getBuf()
	defer putBuf(b)
	st.writeKw(b, "SEND ON CONVERSATION ")
	st.writeExpr(b, s.Conversation)
	if s.MessageType != nil {
		st.writeKw(b, " MESSAGE TYPE ")
		st.writeExpr(b, s.MessageType)
	}
	if s.Body != nil {
		b.WriteString(" (")
		st.writeExpr(b, s.Body)
		b.WriteByte(')')
	}
	return b.String()
}

// ReceiveStatement reads messages from a Service Broker queue.
type ReceiveStatement struct {
	Top                *TopClause
	Columns            []Expression
	Queue, Into, Where Expression
}

func (*ReceiveStatement) statementNode()       {}
func (*ReceiveStatement) TokenLiteral() string { return "RECEIVE" }
func (s *ReceiveStatement) Children() []Node {
	var out []Node
	if s.Top != nil {
		out = append(out, s.Top)
	}
	out = appendExprChildren(out, s.Columns)
	out = append(out, s.Queue)
	if s.Into != nil {
		out = append(out, s.Into)
	}
	if s.Where != nil {
		out = append(out, s.Where)
	}
	return out
}
func (s *ReceiveStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *ReceiveStatement) RenderSQL(st DDLStyle) string {
	b := getBuf()
	defer putBuf(b)
	st.writeKw(b, "RECEIVE ")
	if s.Top != nil {
		st.writeKw(b, "TOP (")
		st.writeExpr(b, s.Top.Count)
		b.WriteString(") ")
	}
	st.writeExprList(b, s.Columns)
	st.writeKw(b, " FROM ")
	st.writeExpr(b, s.Queue)
	if s.Into != nil {
		st.writeKw(b, " INTO ")
		st.writeExpr(b, s.Into)
	}
	if s.Where != nil {
		st.writeKw(b, " WHERE ")
		st.writeExpr(b, s.Where)
	}
	return b.String()
}
