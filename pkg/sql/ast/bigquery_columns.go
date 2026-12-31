// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// BigQueryColumnTypeClause is the leading ColumnConstraint entry that
// holds an annotated BigQuery data type in Expr. This reuses the column's
// child list and avoids enlarging every ColumnDef for the dialect-specific
// form. Type stays empty on the column, and the entry writes the data type
// in the same position, before the column's own constraints.
const BigQueryColumnTypeClause = "BIGQUERY COLUMN TYPE"

// BigQueryType returns the annotated data type of a BigQuery column, if present.
func (c *ColumnDef) BigQueryType() *BigQueryColumnType {
	if len(c.Constraints) != 0 && c.Constraints[0].Type == BigQueryColumnTypeClause {
		t, _ := c.Constraints[0].Expr.(*BigQueryColumnType)
		return t
	}
	return nil
}

// BigQueryColumnType represents a type in a column definition containing
// struct field annotations. Fields belongs to STRUCT, Element to ARRAY or
// RANGE, and Parameters to types such as NUMERIC(precision, scale).
type BigQueryColumnType struct {
	Name       string
	NameQuote  NameQuote
	Parameters []Expression
	Element    *BigQueryColumnType
	Fields     []BigQueryStructField
}

func (*BigQueryColumnType) expressionNode()        {}
func (t *BigQueryColumnType) TokenLiteral() string { return t.Name }
func (t *BigQueryColumnType) Children() []Node {
	nodes := nodifyExpressions(t.Parameters)
	if t.Element != nil {
		nodes = append(nodes, t.Element)
	}
	for i := range t.Fields {
		nodes = append(nodes, &t.Fields[i])
	}
	return nodes
}

func (t *BigQueryColumnType) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	t.writeSQL(buf)
	return buf.String()
}

func (t *BigQueryColumnType) writeSQL(buf *bytes.Buffer) {
	if t.NameQuote != 0 {
		writeNameQ(buf, t.Name, t.NameQuote)
	} else {
		writeDataType(buf, t.Name)
	}
	switch {
	case t.Element != nil:
		buf.WriteByte('<')
		t.Element.writeSQL(buf)
		buf.WriteByte('>')
	case len(t.Fields) != 0:
		buf.WriteByte('<')
		for i := range t.Fields {
			if i > 0 {
				buf.WriteString(", ")
			}
			t.Fields[i].writeSQL(buf)
		}
		buf.WriteByte('>')
	case t.Parameters != nil:
		buf.WriteByte('(')
		writeExprList(buf, t.Parameters)
		buf.WriteByte(')')
	}
}

func (t *BigQueryColumnType) releaseChildren(queue []Expression) []Expression {
	queue = append(queue, t.Parameters...)
	if t.Element != nil {
		queue = append(queue, t.Element)
	}
	for i := range t.Fields {
		f := &t.Fields[i]
		if f.Name != nil {
			queue = append(queue, f.Name)
		}
		if f.Type != nil {
			queue = append(queue, f.Type)
		}
		if f.Collation != nil {
			queue = append(queue, f.Collation)
		}
		queue = append(queue, f.Options...)
	}
	return queue
}

// BigQueryStructField is one field and its annotations in STRUCT<...>.
type BigQueryStructField struct {
	Name      *Identifier
	Type      *BigQueryColumnType
	NotNull   bool
	Collation *LiteralValue
	Options   []Expression
}

func (f *BigQueryStructField) TokenLiteral() string {
	if f.Name != nil {
		return f.Name.Name
	}
	if f.Type != nil {
		return f.Type.Name
	}
	return ""
}

func (f *BigQueryStructField) Children() []Node {
	nodes := make([]Node, 0, 3+len(f.Options))
	if f.Name != nil {
		nodes = append(nodes, f.Name)
	}
	if f.Type != nil {
		nodes = append(nodes, f.Type)
	}
	if f.Collation != nil {
		nodes = append(nodes, f.Collation)
	}
	return append(nodes, nodifyExpressions(f.Options)...)
}

func (f *BigQueryStructField) writeSQL(buf *bytes.Buffer) {
	if f.Name != nil {
		writeColumnRef(buf, f.Name)
		buf.WriteByte(' ')
	}
	if f.Type != nil {
		f.Type.writeSQL(buf)
	}
	if f.NotNull {
		buf.WriteString(" NOT NULL")
	}
	if f.Collation != nil {
		buf.WriteString(" COLLATE ")
		f.Collation.writeSQL(buf)
	}
	if f.Options != nil {
		buf.WriteString(" OPTIONS (")
		writeExprList(buf, f.Options)
		buf.WriteByte(')')
	}
}
