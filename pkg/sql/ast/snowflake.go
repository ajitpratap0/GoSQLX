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

// PolicyBinding names a Snowflake policy and its input columns.
type PolicyBinding struct {
	Name         string
	NameQuote    NameQuote
	Columns      []string
	ColumnQuotes []NameQuote
	With         bool // optional WITH on row access policies
	RowAccess    bool // ON instead of USING
}

func (*PolicyBinding) expressionNode() {}

func (b *PolicyBinding) TokenLiteral() string { return b.Name }

func (*PolicyBinding) Children() []Node { return nil }

func (b *PolicyBinding) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	b.write(buf, DDLStyle{})
	return buf.String()
}

func (b *PolicyBinding) write(buf *bytes.Buffer, st DDLStyle) {
	writeQualifiedNameQ(buf, b.Name, st.nq(b.NameQuote))
	if len(b.Columns) > 0 {
		if b.RowAccess {
			st.writeKw(buf, " ON (")
		} else {
			st.writeKw(buf, " USING (")
		}
		writeColumnNameListQ(buf, b.Columns, st.nqList(b.ColumnQuotes, len(b.Columns)))
		buf.WriteByte(')')
	}
}

func (b *PolicyBinding) writeRowAccess(buf *bytes.Buffer, st DDLStyle) {
	if b == nil {
		return
	}
	if b.With {
		st.writeKw(buf, " WITH")
	}
	st.writeKw(buf, " ROW ACCESS POLICY ")
	b.write(buf, st)
}

// FlowStatement connects Snowflake statements whose results are available
// to later steps as $1, $2, etc.
type FlowStatement struct{ Steps []Statement }

func (*FlowStatement) statementNode() {}

func (*FlowStatement) TokenLiteral() string { return "->>" }

func (s *FlowStatement) Children() []Node {
	out := make([]Node, len(s.Steps))
	for i, v := range s.Steps {
		out[i] = v
	}
	return out
}

func (s *FlowStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *FlowStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	for i, v := range s.Steps {
		if i != 0 {
			b.WriteString(st.sep() + "->> ")
		}
		b.WriteString(st.stmtText(v))
	}
	return b.String()
}

// CommentStatement annotates an existing Snowflake object.
type CommentStatement struct {
	IfExists   bool
	ObjectKind string
	Object     ObjectName
	Comment    Expression
}

func (*CommentStatement) statementNode() {}

func (*CommentStatement) TokenLiteral() string { return "COMMENT" }

func (s *CommentStatement) Children() []Node { return []Node{&s.Object, s.Comment} }

func (s *CommentStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *CommentStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	b.WriteString(st.kw("COMMENT "))
	if s.IfExists {
		b.WriteString(st.kw("IF EXISTS "))
	}
	b.WriteString(st.kw("ON " + KeywordWordsText(s.ObjectKind) + " "))
	writeObjectName(&b, s.Object, st)
	b.WriteString(st.kw(" IS "))
	b.WriteString(st.exprText(s.Comment))
	return b.String()
}

// AnonymousProcedureStatement declares and calls a Snowflake procedure.
// Body is the procedure source supplied as a string literal.
type AnonymousProcedureStatement struct {
	Name              ObjectName
	Parameters        []*ColumnDef
	Returns           string
	ReturnsTable      bool // includes the schema-less RETURNS TABLE ()
	ReturnColumns     []*ColumnDef
	RuntimeVersion    Expression
	Packages, Imports []Expression
	Handler           Expression
	Language          string
	Body              Expression
	Call              *CallStatement
}

func (*AnonymousProcedureStatement) statementNode() {}

func (*AnonymousProcedureStatement) TokenLiteral() string { return "WITH" }

func (s *AnonymousProcedureStatement) Children() []Node {
	out := []Node{&s.Name}
	for _, p := range s.Parameters {
		out = append(out, p)
	}
	for _, c := range s.ReturnColumns {
		out = append(out, c)
	}
	if s.RuntimeVersion != nil {
		out = append(out, s.RuntimeVersion)
	}
	for _, e := range s.Packages {
		out = append(out, e)
	}
	for _, e := range s.Imports {
		out = append(out, e)
	}
	if s.Handler != nil {
		out = append(out, s.Handler)
	}
	if s.Body != nil {
		out = append(out, s.Body)
	}
	return append(out, s.Call)
}

func (s *AnonymousProcedureStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *AnonymousProcedureStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	b.WriteString(st.kw("WITH "))
	writeObjectName(&b, s.Name, st)
	b.WriteString(st.kw(" AS PROCEDURE "))
	writeProcedureColumns(&b, s.Parameters)
	b.WriteString(st.kw(" RETURNS "))
	if s.ReturnsTable {
		b.WriteString(st.kw("TABLE "))
		writeProcedureColumns(&b, s.ReturnColumns)
	} else {
		b.WriteString(QuoteDataType(s.Returns))
	}
	if s.Language != "" {
		b.WriteString(st.kw(" LANGUAGE " + KeywordWordsText(s.Language)))
	}
	if s.RuntimeVersion != nil {
		b.WriteString(st.kw(" RUNTIME_VERSION = "))
		b.WriteString(st.exprText(s.RuntimeVersion))
	}
	writeProcedureList(&b, st, " PACKAGES = (", s.Packages)
	writeProcedureList(&b, st, " IMPORTS = (", s.Imports)
	if s.Handler != nil {
		b.WriteString(st.kw(" HANDLER = "))
		b.WriteString(st.exprText(s.Handler))
	}
	if s.Body != nil {
		b.WriteString(st.kw(" AS "))
		b.WriteString(st.exprText(s.Body))
	}
	b.WriteString(st.sep())
	b.WriteString(st.stmtText(s.Call))
	return b.String()
}

// IsFlowResult reports whether t names the result of an earlier step of a
// Snowflake flow (FROM $1) and so is not a table.
func (t *TableReference) IsFlowResult() bool {
	return t.Modifiers != nil && t.Modifiers.FlowResult
}

// ValidFlowResult checks a bare Snowflake flow step reference.
func ValidFlowResult(name string) bool {
	if len(name) < 2 || name[0] != '$' || name[1] == '0' {
		return false
	}
	for _, r := range name[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// LambdaParameter is a Snowflake typed lambda argument (x INT -> ...).
type LambdaParameter struct {
	Name     *Identifier
	DataType string
}

func (*LambdaParameter) expressionNode() {}

func (a *LambdaParameter) TokenLiteral() string { return a.Name.Name }

func (a *LambdaParameter) Children() []Node { return []Node{a.Name} }

func (a *LambdaParameter) SQL() string { return a.Name.SQL() + " " + QuoteDataType(a.DataType) }

func writeProcedureColumns(b *strings.Builder, cols []*ColumnDef) {
	b.WriteByte('(')
	for i, c := range cols {
		if i != 0 {
			b.WriteString(", ")
		}
		b.WriteString(ColumnDefSQL(c))
	}
	b.WriteByte(')')
}
func writeProcedureList(b *strings.Builder, st DDLStyle, kw string, items []Expression) {
	if len(items) == 0 {
		return
	}
	b.WriteString(st.kw(kw))
	for i, e := range items {
		if i != 0 {
			b.WriteString(", ")
		}
		b.WriteString(st.exprText(e))
	}
	b.WriteByte(')')
}
