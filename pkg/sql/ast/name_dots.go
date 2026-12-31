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

import "strings"

// NameDots records which dots of a joined name are text of a delimited part
// and do not separate two parts: s."a.b" and s.a.b are both kept as "s.a.b".
// Dot 0 is the last dot of the full name (Table + "." + Name for an
// Identifier); the last MaxNameDots dots can be recorded. The zero value
// means that every dot separates two parts, which is so for all but a few
// names.
//
// It is kept beside NameQuote and not in it, so that the nodes the parser
// allocates for every query keep their size: Identifier and FunctionCall hold
// it in padding, and a TableReference in its Modifiers, which only such a
// table then needs. It counts only for a part that NameQuote marks as
// delimited, so replacing a name and clearing its marks also drops its dots.
type NameDots uint8

// MaxNameDots is the number of dots of a name, counted from its end, that a
// NameDots can record.
const MaxNameDots = 8

// AppendPart returns d extended by one more trailing part, whose own text
// contains dots dots; delimited reports that the part is a delimited
// identifier. ok is false when a dot inside a part cannot be recorded.
func (d NameDots) AppendPart(dots int, delimited bool) (out NameDots, ok bool) {
	if d != 0 {
		if dots+1 >= MaxNameDots || d>>uint(MaxNameDots-dots-1) != 0 {
			return 0, false
		}
		out = d << uint(dots+1)
	}
	if delimited && dots > 0 {
		if dots > MaxNameDots {
			return 0, false
		}
		out |= NameDots(1<<uint(dots) - 1)
	}
	return out, true
}

// inner reports whether dot i of the full name is text of a part.
func (d NameDots) inner(i int) bool { return i < MaxNameDots && d&(1<<uint(i)) != 0 }

// partCount returns the number of parts of name, which is followed by after
// more dots in the full name.
func (d NameDots) partCount(name string, after int) int {
	dots := strings.Count(name, ".")
	n := dots + 1
	for i := 0; d != 0 && i < dots; i++ {
		if d.inner(after + i) {
			n--
		}
	}
	return n
}

// cutPart splits the first part off name, which has dots dots and is followed
// by after more in the full name. more reports that a separator followed the
// part; rest then has left dots.
func (d NameDots) cutPart(name string, dots, after int) (part, rest string, left int, more bool) {
	from := 0
	for {
		i := strings.IndexByte(name[from:], '.')
		if i < 0 {
			return name, "", 0, false
		}
		i += from
		dots--
		if !d.inner(after + dots) {
			return name[:i], name[i+1:], dots, true
		}
		from = i + 1
	}
}

// valid returns d when every part of name with a dot in its text is marked as
// delimited in q, and 0 otherwise: d then describes a name since replaced.
// name is followed by after more dots in the full name, and its last part is
// part last of it.
func (d NameDots) valid(name string, q NameQuote, after, last int) NameDots {
	if d == 0 {
		return 0
	}
	idx := last + d.partCount(name, after) - 1
	for dots, more := strings.Count(name, "."), true; more; idx-- {
		var part string
		part, name, dots, more = d.cutPart(name, dots, after)
		if strings.IndexByte(part, '.') >= 0 && !q.Part(idx) {
			return 0
		}
	}
	return d
}

// PartCount returns the number of parts of a dotted name whose delimiters are
// recorded in q and d.
func (d NameDots) PartCount(name string, q NameQuote) int {
	if q.WholeFor(name) {
		return 1
	}
	return d.valid(name, q, 0, 0).partCount(name, 0)
}

// QuoteQualifiedNameDots returns a dotted table or view name as
// QuoteQualifiedNameWith does, writing a part with dots in its text (d) as
// one delimited part.
func QuoteQualifiedNameDots(name string, q NameQuote, d NameDots) string {
	if d == 0 {
		return QuoteQualifiedNameWith(name, q)
	}
	buf := getBuf()
	defer putBuf(buf)
	writeQualifiedNameDots(buf, name, q, d)
	return buf.String()
}

// NameDots returns the dots of Table + "." + Name that are text of a part.
func (i *Identifier) NameDots() NameDots { return i.dots }

// SetNameDots records the dots of Table + "." + Name that are text of a part.
func (i *Identifier) SetNameDots(d NameDots) { i.dots = d }

// NameDots returns the dots of Name that are text of a part.
func (f *FunctionCall) NameDots() NameDots { return f.dots }

// SetNameDots records the dots of Name that are text of a part.
func (f *FunctionCall) SetNameDots(d NameDots) { f.dots = d }

// NameDots returns the dots of Name that are text of a part.
func (t *TableReference) NameDots() NameDots {
	if t.Modifiers == nil {
		return 0
	}
	return t.Modifiers.nameDots
}

// SetNameDots records the dots of Name that are text of a part, allocating
// Modifiers when d needs it.
func (t *TableReference) SetNameDots(d NameDots) {
	if t.Modifiers == nil {
		if d == 0 {
			return
		}
		t.Modifiers = &TableModifiers{}
	}
	t.Modifiers.nameDots = d
}

// TableDots returns the dots of Tables[i] that are text of a part.
func (f *ForClause) TableDots(i int) NameDots { return dotsAt(f.tableDots, i) }

// SetTableDots records the dots of Tables[i] that are text of a part.
func (f *ForClause) SetTableDots(i int, d NameDots) { setDotsAt(&f.tableDots, i, d) }

// dotsAt reads a list whose trailing zero entries may be absent.
func dotsAt(ds []NameDots, i int) NameDots {
	if i >= 0 && i < len(ds) {
		return ds[i]
	}
	return 0
}

// setDotsAt allocates only once a name in the list needs dots recorded.
func setDotsAt(ds *[]NameDots, i int, d NameDots) {
	if i < 0 {
		return
	}
	if i >= len(*ds) {
		if d == 0 {
			return
		}
		*ds = append(*ds, make([]NameDots, i+1-len(*ds))...)
	}
	(*ds)[i] = d
}

// Parts splits a joined name for metadata extraction. It returns the first
// three parts and the total count, respecting dots inside delimited parts.
func (d NameDots) Parts(name string, q NameQuote) (parts [3]string, n int) {
	if q.WholeFor(name) {
		parts[0] = name
		return parts, 1
	}
	d = d.valid(name, q, 0, 0)
	n = d.partCount(name, 0)
	dots := strings.Count(name, ".")
	for i := 0; i < n && i < len(parts); i++ {
		parts[i], name, dots, _ = d.cutPart(name, dots, 0)
	}
	return parts, n
}

// TableNameDots returns the dots of TableName that are text of a part.
func (i *InsertStatement) TableNameDots() NameDots { return i.extrasRO().tableNameDots }

// SetTableNameDots records the dots of TableName that are text of a part.
func (i *InsertStatement) SetTableNameDots(d NameDots) {
	if d != 0 || i.Extras != nil {
		i.EnsureExtras().tableNameDots = d
	}
}

// TableNameDots returns the dots of TableName that are text of a part.
func (u *UpdateStatement) TableNameDots() NameDots { return u.tableNameDots }

// SetTableNameDots records the dots of TableName that are text of a part.
func (u *UpdateStatement) SetTableNameDots(d NameDots) { u.tableNameDots = d }

// TableNameDots returns the dots of TableName that are text of a part.
func (d *DeleteStatement) TableNameDots() NameDots { return d.tableNameDots }

// SetTableNameDots records the dots of TableName that are text of a part.
func (d *DeleteStatement) SetTableNameDots(dots NameDots) { d.tableNameDots = dots }

// TableNameDots returns the dots of TableName that are text of a part.
func (r *ReplaceStatement) TableNameDots() NameDots { return r.tableNameDots }

// SetTableNameDots records the dots of TableName that are text of a part.
func (r *ReplaceStatement) SetTableNameDots(d NameDots) { r.tableNameDots = d }

// NameDots returns the dots of Name that are text of a part.
func (c *CreateTableStatement) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *CreateTableStatement) SetNameDots(d NameDots) { c.nameDots = d }

// NameDots returns the dots of Name that are text of a part.
func (c *CreateIndexStatement) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *CreateIndexStatement) SetNameDots(d NameDots) { c.nameDots = d }

// TableDots returns the dots of Table that are text of a part.
func (c *CreateIndexStatement) TableDots() NameDots { return c.tableDots }

// SetTableDots records the dots of Table that are text of a part.
func (c *CreateIndexStatement) SetTableDots(d NameDots) { c.tableDots = d }

// NameDots returns the dots of Name that are text of a part.
func (c *CreateViewStatement) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *CreateViewStatement) SetNameDots(d NameDots) { c.nameDots = d }

// NameDots returns the dots of Name that are text of a part.
func (c *CreateMaterializedViewStatement) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *CreateMaterializedViewStatement) SetNameDots(d NameDots) { c.nameDots = d }

// NameDots returns the dots of Name that are text of a part.
func (r *RefreshMaterializedViewStatement) NameDots() NameDots { return r.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (r *RefreshMaterializedViewStatement) SetNameDots(d NameDots) { r.nameDots = d }

// NameDots returns the dots of Names[i] that are text of a part.
func (d *DropStatement) NameDots(i int) NameDots { return dotsAt(d.nameDots, i) }

// SetNameDots records the dots of Names[i] that are text of a part.
func (d *DropStatement) SetNameDots(i int, dots NameDots) { setDotsAt(&d.nameDots, i, dots) }

// TableDots returns the dots of Tables[i] that are text of a part.
func (t *TruncateStatement) TableDots(i int) NameDots { return dotsAt(t.tableDots, i) }

// SetTableDots records the dots of Tables[i] that are text of a part.
func (t *TruncateStatement) SetTableDots(i int, d NameDots) { setDotsAt(&t.tableDots, i, d) }

// TableDots returns the dots of Table that are text of a part.
func (m *MultiInsertInto) TableDots() NameDots { return m.tableDots }

// SetTableDots records the dots of Table that are text of a part.
func (m *MultiInsertInto) SetTableDots(d NameDots) { m.tableDots = d }

// IntoDots returns the dots of Into that are text of a part.
func (l *LogErrorsClause) IntoDots() NameDots { return l.intoDots }

// SetIntoDots records the dots of Into that are text of a part.
func (l *LogErrorsClause) SetIntoDots(d NameDots) { l.intoDots = d }

// NameDots returns the dots of Name that are text of a part.
func (o *ObjectName) NameDots() NameDots { return o.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (o *ObjectName) SetNameDots(d NameDots) { o.nameDots = d }

// NameDots returns the dots of Name that are text of a part.
func (c *CallStatement) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *CallStatement) SetNameDots(d NameDots) { c.nameDots = d }

// SourceDots returns the dots of the source table name that are text of a part.
func (c *CreateTableExtras) SourceDots() NameDots { return c.sourceDots }

// SetSourceDots records the dots of the source table name that are text of a part.
func (c *CreateTableExtras) SetSourceDots(d NameDots) { c.sourceDots = d }

// InheritsDots returns the dots of Inherits[i] that are text of a part.
func (c *CreateTableExtras) InheritsDots(i int) NameDots { return dotsAt(c.inheritsDots, i) }

// SetInheritsDots records the dots of Inherits[i] that are text of a part.
func (c *CreateTableExtras) SetInheritsDots(i int, d NameDots) { setDotsAt(&c.inheritsDots, i, d) }

// ToDots returns the dots of the TO target that are text of a part.
func (v *ViewExtras) ToDots() NameDots { return v.toDots }

// SetToDots records the dots of the TO target that are text of a part.
func (v *ViewExtras) SetToDots(d NameDots) { v.toDots = d }

// OnTableDots returns the dots of OnTable that are text of a part.
func (d *DropExtras) OnTableDots() NameDots { return d.onTableDots }

// SetOnTableDots records the dots of OnTable that are text of a part.
func (d *DropExtras) SetOnTableDots(dots NameDots) { d.onTableDots = dots }

// NameDots returns the dots of Name that are text of a part.
func (c *ConstraintUsingIndex) NameDots() NameDots { return c.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (c *ConstraintUsingIndex) SetNameDots(d NameDots) { c.nameDots = d }

// TableDots returns the dots of Table that are text of a part.
func (r *ReferenceDefinition) TableDots() NameDots { return r.tableDots }

// SetTableDots records the dots of Table that are text of a part.
func (r *ReferenceDefinition) SetTableDots(d NameDots) { r.tableDots = d }

// NameDots returns the dots of Name that are text of a part.
func (a *AlterStatement) NameDots() NameDots { return a.nameDots }

// SetNameDots records the dots of Name that are text of a part.
func (a *AlterStatement) SetNameDots(d NameDots) { a.nameDots = d }

// CollateDots returns the dots of Collate that are text of a part.
func (a *AlterTableOperation) CollateDots() NameDots { return a.collateDots }

// SetCollateDots records the dots of Collate that are text of a part.
func (a *AlterTableOperation) SetCollateDots(d NameDots) { a.collateDots = d }

func (c *ColumnDef) NameDots() NameDots { return c.nameDots }

func (c *ColumnDef) SetNameDots(d NameDots) { c.nameDots = d }

// TableDots returns the dots of Table that are text of a part.
func (a *AlterPolicyOperation) TableDots() NameDots { return a.tableDots }

// SetTableDots records the dots of Table that are text of a part.
func (a *AlterPolicyOperation) SetTableDots(d NameDots) { a.tableDots = d }

// LikeTableDots returns the dots of LikeTable that are text of a part.
func (t *TableConstraint) LikeTableDots() NameDots { return t.likeTableDots }

// SetLikeTableDots records the dots of LikeTable that are text of a part.
func (t *TableConstraint) SetLikeTableDots(d NameDots) { t.likeTableDots = d }

// ColumnDots returns the dots of Column that are text of a part.
func (s *SetClause) ColumnDots() NameDots { return s.columnDots }

// SetColumnDots records the dots of Column that are text of a part.
func (s *SetClause) SetColumnDots(d NameDots) { s.columnDots = d }

// ColumnIdentifier returns the single-column target as an Identifier, for
// code that reads the column as an expression.
func (s *SetClause) ColumnIdentifier() *Identifier {
	id := &Identifier{Name: s.Column, Quotes: s.ColumnQuote, dots: s.columnDots}
	for i, dot := len(s.Column)-1, 0; i >= 0; i-- {
		if s.Column[i] != '.' {
			continue
		}
		if !s.columnDots.inner(dot) {
			id.Table, id.Name = s.Column[:i], s.Column[i+1:]
			break
		}
		dot++
	}
	return id
}

// ColumnDots returns the dots of Columns[i] that are text of a part.
func (s *SetTuple) ColumnDots(i int) NameDots { return dotsAt(s.dots, i) }

// SetColumnDots records the dots of Columns[i] that are text of a part.
func (s *SetTuple) SetColumnDots(i int, d NameDots) { setDotsAt(&s.dots, i, d) }

// SequenceDots returns the dots of Sequence that are text of a part.
func (n *NextValueForExpression) SequenceDots() NameDots { return n.sequenceDots }

// SetSequenceDots records the dots of Sequence that are text of a part.
func (n *NextValueForExpression) SetSequenceDots(d NameDots) { n.sequenceDots = d }
