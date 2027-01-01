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

// JSONTable holds the path name, bindings, columns and row-level behavior
// following the path expression in a JSON_TABLE argument or NESTED column.
type JSONTable struct {
	PathName *Ident
	JSONClauses
	Columns       []*JSONTableColumn
	BeforeColumns bool // Oracle writes row handlers before COLUMNS
}

func (*JSONTable) expressionNode()      {}
func (*JSONTable) TokenLiteral() string { return "COLUMNS" }
func (t *JSONTable) Children() []Node   { return t.appendChildren(nil) }

func (t *JSONTable) appendChildren(nodes []Node) []Node {
	if t.PathName != nil {
		nodes = append(nodes, t.PathName)
	}
	nodes = appendExprChildren(nodes, t.Passing)
	if t.BeforeColumns {
		nodes = appendExprChildren(nodes, t.Tail)
	}
	for _, col := range t.Columns {
		nodes = append(nodes, col)
	}
	if !t.BeforeColumns {
		nodes = appendExprChildren(nodes, t.Tail)
	}
	return nodes
}

// JSONTableColumn models one value, EXISTS, FOR ORDINALITY or NESTED
// column. Options precede PATH and handlers follow it.
type JSONTableColumn struct {
	Name               *Ident
	Type               string
	Ordinality, Exists bool
	Options            JSONClauses
	Path               Expression
	Handlers           JSONClauses
	Nested             *JSONTable
	NestedPath         bool // explicit PATH after NESTED
}

func (*JSONTableColumn) expressionNode() {}
func (c *JSONTableColumn) TokenLiteral() string {
	if c.Name != nil {
		return c.Name.Name
	}
	return "NESTED"
}
func (c *JSONTableColumn) Children() []Node { return c.appendChildren(nil) }

func (c *JSONTableColumn) appendChildren(nodes []Node) []Node {
	if c.Name != nil {
		nodes = append(nodes, c.Name)
	}
	nodes = c.Options.appendChildren(nodes)
	nodes = appendExprChild(nodes, c.Path)
	nodes = c.Handlers.appendChildren(nodes)
	if c.Nested != nil {
		nodes = append(nodes, c.Nested)
	}
	return nodes
}
func (t *JSONTable) SQL() string {
	if t == nil {
		return ""
	}
	b := getBuf()
	defer putBuf(b)
	t.writeSQL(b)
	return b.String()
}
func (t *JSONTable) writeSQL(b *bytes.Buffer) {
	if t.PathName != nil {
		b.WriteString("AS ")
		b.WriteString(QuoteNameWith(t.PathName.Name, t.PathName.Quote))
		b.WriteByte(' ')
	}
	if len(t.Passing) > 0 {
		b.WriteString("PASSING ")
		writeExprList(b, t.Passing)
		b.WriteByte(' ')
	}
	if t.BeforeColumns {
		for _, x := range t.Tail {
			writeExpr(b, x)
			b.WriteByte(' ')
		}
	}
	b.WriteString("COLUMNS (")
	for i, col := range t.Columns {
		if i > 0 {
			b.WriteString(", ")
		}
		col.writeSQL(b)
	}
	b.WriteByte(')')
	if !t.BeforeColumns {
		for _, x := range t.Tail {
			b.WriteByte(' ')
			writeExpr(b, x)
		}
	}
}
func (c *JSONTableColumn) SQL() string {
	if c == nil {
		return ""
	}
	b := getBuf()
	defer putBuf(b)
	c.writeSQL(b)
	return b.String()
}
func (c *JSONTableColumn) writeSQL(b *bytes.Buffer) {
	if c.Nested != nil {
		b.WriteString("NESTED ")
		if c.NestedPath {
			b.WriteString("PATH ")
		}
		writeExpr(b, c.Path)
		b.WriteByte(' ')
		c.Nested.writeSQL(b)
		return
	}
	if c.Name != nil {
		b.WriteString(QuoteColumnNameWith(c.Name.Name, c.Name.Quote))
	}
	if c.Ordinality {
		b.WriteString(" FOR ORDINALITY")
		return
	}
	if c.Type != "" {
		b.WriteByte(' ')
		writeDataType(b, c.Type)
	}
	if c.Exists {
		b.WriteString(" EXISTS")
	}
	c.Options.writeSQL(b)
	if c.Path != nil {
		b.WriteString(" PATH ")
		writeExpr(b, c.Path)
	}
	c.Handlers.writeSQL(b)
}

func (f *FunctionCall) hasJSONTable() bool {
	if len(f.Arguments) == 0 {
		return false
	}
	arg, ok := f.Arguments[len(f.Arguments)-1].(*ClauseArgument)
	return ok && arg != nil && arg.Table != nil
}
