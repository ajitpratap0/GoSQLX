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

// sql_alter.go - shared SQL writer for ALTER TABLE, ALTER ROLE, ALTER POLICY
// and ALTER CONNECTOR. AlterStatement.SQL() and the formatter both use it;
// DDLStyle carries the formatter's keyword casing and clause separator.

package ast

import (
	"bytes"
	"strings"
)

// ClickHouseCreateTableOptions holds optional ClickHouse CREATE TABLE syntax.
type ClickHouseCreateTableOptions struct {
	Name           *ClickHouseParameterizedName
	AsFunction     *FunctionCall
	Empty          bool // EMPTY AS ...
	TrailingComma  bool // trailing comma in the element list
	ImplicitSchema bool // an engine such as TimeSeries supplies the columns
}

func (c *CreateTableStatement) EnsureClickHouse() *ClickHouseCreateTableOptions {
	if c.ClickHouse == nil {
		c.ClickHouse = &ClickHouseCreateTableOptions{}
	}
	return c.ClickHouse
}

func (c *CreateTableStatement) HasClickHouseTableFunction() bool {
	return c.ClickHouse != nil && c.ClickHouse.AsFunction != nil
}

// ClickHouseParameterizedName is a database-qualified or unqualified name
// with an identifier parameter in at least one part.
type ClickHouseParameterizedName struct {
	Parts []Expression // Identifier or ClickHouseIdentifierParameter
}

func (n ClickHouseParameterizedName) TokenLiteral() string { return "parameterized name" }
func (n ClickHouseParameterizedName) Children() []Node     { return nodifyExpressions(n.Parts) }

func (n *ClickHouseParameterizedName) writeSQL(buf *bytes.Buffer) {
	for i, part := range n.Parts {
		if i > 0 {
			buf.WriteByte('.')
		}
		switch part := part.(type) {
		case *Identifier:
			part.writeSQL(buf)
		case *ClickHouseIdentifierParameter:
			part.writeSQL(buf)
		}
	}
}

type ClickHouseIdentifierParameter struct {
	Name string // name of a {name:Identifier} parameter
}

func (*ClickHouseIdentifierParameter) expressionNode()       {}
func (p ClickHouseIdentifierParameter) TokenLiteral() string { return p.Name }
func (p ClickHouseIdentifierParameter) Children() []Node     { return nil }

func ValidClickHouseIdentifierParameter(name string) bool { return isWordIdentifier(name) }

func (p *ClickHouseIdentifierParameter) writeSQL(buf *bytes.Buffer) {
	if p != nil && ValidClickHouseIdentifierParameter(p.Name) {
		buf.WriteByte('{')
		buf.WriteString(p.Name)
		buf.WriteString(":Identifier}")
	}
}

func writeParameterizedDropNames(buf *bytes.Buffer, d *DropStatement, st DDLStyle) {
	quotes := st.nqList(d.NameQuotes, len(d.Names))
	for i, name := range d.Names {
		if i > 0 {
			buf.WriteString(", ")
		}
		if i < len(d.ParameterizedNames) && d.ParameterizedNames[i] != nil {
			d.ParameterizedNames[i].writeSQL(buf)
		} else {
			writeQualifiedNameDots(buf, name, nameQuoteAt(quotes, i), d.NameDots(i))
		}
	}
}

// ClickHouseProjection is a projection query with optional storage settings.
type ClickHouseProjection struct {
	Query Statement
	// Index and IndexType are the parts of the PROJECTION name INDEX expr
	// TYPE type form, which has no Query.
	Index     Expression
	IndexType *Identifier
	Settings  []QuerySetting
}

func (*ClickHouseProjection) expressionNode()      {}
func (*ClickHouseProjection) TokenLiteral() string { return "PROJECTION" }
func (p *ClickHouseProjection) Children() []Node {
	var children []Node
	if p.Query != nil {
		children = append(children, p.Query)
	}
	children = appendExprChild(children, p.Index)
	if p.IndexType != nil {
		children = append(children, p.IndexType)
	}
	return appendSettingValues(children, p.Settings)
}

func writeProjection(buf *bytes.Buffer, tc *TableConstraint, ifNotExists bool, st DDLStyle) {
	st.writeKw(buf, "PROJECTION ")
	if ifNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	writeTableAliasQ(buf, tc.IndexName, st.nq(tc.IndexNameQuote))
	if len(tc.Exprs) > 0 {
		if projection, ok := tc.Exprs[0].(*ClickHouseProjection); ok && projection != nil {
			if projection.Index != nil {
				st.writeKw(buf, " INDEX ")
				st.writeExpr(buf, projection.Index)
				st.writeKw(buf, " TYPE ")
				if projection.IndexType != nil {
					st.writeExpr(buf, projection.IndexType)
				}
			} else {
				buf.WriteString(" (")
				writeStmt(buf, projection.Query) // on one line, also in ALTER TABLE
				buf.WriteByte(')')
			}
			if len(projection.Settings) > 0 {
				st.writeKw(buf, " WITH SETTINGS ")
				buf.WriteByte('(')
				writeDDLSettings(buf, projection.Settings, st)
				buf.WriteByte(')')
			}
			return
		}
	}
	writeSpacedArgs(buf, tc.Text)
}

// ClickHouseStorageOrder is an engine ORDER BY key list with optional
// explicit sort directions. A plain expression stays in TableEngineClauses.OrderBy.
type ClickHouseStorageOrder struct {
	Keys          []ClickHouseStorageKey
	Direction     string // optional direction after the whole tuple
	Tuple         string // optional explicit tuple(...) spelling
	Parenthesized bool
	TrailingComma bool
}

type ClickHouseStorageKey struct {
	Expr      Expression
	Direction string
}

func (*ClickHouseStorageOrder) TokenLiteral() string { return "ORDER BY" }
func (o *ClickHouseStorageOrder) Children() []Node {
	children := make([]Node, 0, len(o.Keys))
	for _, key := range o.Keys {
		children = appendExprChild(children, key.Expr)
	}
	return children
}

func ClickHouseStorageDirection(word string) string {
	switch word {
	case "ASC", "ASCENDING", "DESC", "DESCENDING":
		return word
	}
	return ""
}

func (o *ClickHouseStorageOrder) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	if o.Parenthesized {
		if strings.EqualFold(o.Tuple, "tuple") {
			buf.WriteString(o.Tuple)
		}
		buf.WriteByte('(')
	}
	for i, key := range o.Keys {
		if i > 0 {
			buf.WriteString(", ")
		}
		st.writeExpr(buf, key.Expr)
		writeStorageDirection(buf, st, key.Direction)
	}
	if o.TrailingComma {
		buf.WriteByte(',')
	}
	if o.Parenthesized {
		buf.WriteByte(')')
	}
	writeStorageDirection(buf, st, o.Direction)
}

func writeStorageDirection(buf *bytes.Buffer, st DDLStyle, direction string) {
	if kw := ClickHouseStorageDirection(direction); kw != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, kw)
	}
}
