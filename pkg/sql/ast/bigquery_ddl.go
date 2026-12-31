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

// CreateTableFunctionStatement defines a BigQuery table-valued SQL function.
type CreateTableFunctionStatement struct {
	Name                   ObjectName
	OrReplace, IfNotExists bool
	Parenthesized          bool // AS (query)
	Parameters, Returns    []ColumnDef
	Options                []TableOption
	Query                  Statement
}

func (*CreateTableFunctionStatement) statementNode()       {}
func (*CreateTableFunctionStatement) TokenLiteral() string { return "CREATE TABLE FUNCTION" }
func (s *CreateTableFunctionStatement) Children() []Node {
	var nodes []Node
	for i := range s.Parameters {
		nodes = append(nodes, &s.Parameters[i])
	}
	for i := range s.Returns {
		nodes = append(nodes, &s.Returns[i])
	}
	nodes = appendTableOptionChildren(nodes, s.Options)
	if s.Query != nil {
		nodes = append(nodes, s.Query)
	}
	return nodes
}
func (s *CreateTableFunctionStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *CreateTableFunctionStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "CREATE ")
	if s.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	st.writeKw(buf, "TABLE FUNCTION ")
	if s.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	writeQualifiedNameDots(buf, s.Name.Name, st.nq(s.Name.Quote), s.Name.NameDots())
	buf.WriteByte('(')
	writeFunctionColumns(buf, s.Parameters, st)
	buf.WriteByte(')')
	if len(s.Returns) > 0 {
		st.writeKw(buf, " RETURNS TABLE<")
		writeFunctionColumns(buf, s.Returns, st)
		buf.WriteByte('>')
	}
	writeTableOptions(buf, s.Options, st)
	st.writeKw(buf, " AS ")
	if s.Parenthesized {
		buf.WriteByte('(')
	}
	st.writeStmt(buf, s.Query)
	if s.Parenthesized {
		buf.WriteByte(')')
	}
	return buf.String()
}
func writeFunctionColumns(buf *bytes.Buffer, cols []ColumnDef, st DDLStyle) {
	for i, c := range cols {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeNameQ(buf, c.Name, st.nq(c.NameQuote))
		buf.WriteByte(' ')
		writeDataType(buf, c.Type)
	}
}

// ModelOptionsStatement holds BigQuery ALTER MODEL SET OPTIONS and EXPORT MODEL OPTIONS.
type ModelOptionsStatement struct {
	Name             ObjectName
	Export, IfExists bool
	Options          []TableOption
}

func (*ModelOptionsStatement) statementNode() {}
func (s *ModelOptionsStatement) TokenLiteral() string {
	if s.Export {
		return "EXPORT MODEL"
	}
	return "ALTER MODEL"
}
func (s *ModelOptionsStatement) Children() []Node { return appendTableOptionChildren(nil, s.Options) }
func (s *ModelOptionsStatement) SQL() string      { return s.RenderSQL(DDLStyle{}) }
func (s *ModelOptionsStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, s.TokenLiteral())
	buf.WriteByte(' ')
	if s.IfExists {
		st.writeKw(buf, "IF EXISTS ")
	}
	writeQualifiedNameDots(buf, s.Name.Name, st.nq(s.Name.Quote), s.Name.NameDots())
	if !s.Export {
		st.writeKw(buf, " SET")
	}
	writeTableOptions(buf, s.Options, st)
	return buf.String()
}

// UndropSchemaStatement restores a deleted BigQuery dataset.
type UndropSchemaStatement struct {
	Name        ObjectName
	IfNotExists bool
}

func (*UndropSchemaStatement) statementNode()       {}
func (*UndropSchemaStatement) TokenLiteral() string { return "UNDROP SCHEMA" }
func (*UndropSchemaStatement) Children() []Node     { return nil }
func (s *UndropSchemaStatement) SQL() string        { return s.RenderSQL(DDLStyle{}) }
func (s *UndropSchemaStatement) RenderSQL(st DDLStyle) string {
	prefix := st.kw("UNDROP SCHEMA ")
	if s.IfNotExists {
		prefix += st.kw("IF NOT EXISTS ")
	}
	return prefix + QuoteQualifiedNameDots(s.Name.Name, st.nq(s.Name.Quote), s.Name.NameDots())
}
