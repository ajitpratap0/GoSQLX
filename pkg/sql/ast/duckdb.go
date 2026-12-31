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
	"fmt"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ListComprehension is DuckDB's list comprehension:
// [element FOR var[, var] IN list [IF condition]].
type ListComprehension struct {
	// Element is the expression evaluated for each entry of List.
	Element Expression
	// Vars are the loop variables: the entry and, optionally, its index.
	Vars []*Identifier
	// List is the list that is iterated.
	List Expression
	// If is the optional filter condition.
	If  Expression
	Pos models.Location // Source position of the opening bracket
}

func (l *ListComprehension) expressionNode()     {}
func (l ListComprehension) TokenLiteral() string { return "[" }

// Children returns the element, the variables, the list and the condition.
func (l ListComprehension) Children() []Node {
	nodes := make([]Node, 0, 3+len(l.Vars))
	if l.Element != nil {
		nodes = append(nodes, l.Element)
	}
	for _, v := range l.Vars {
		if v != nil {
			nodes = append(nodes, v)
		}
	}
	if l.List != nil {
		nodes = append(nodes, l.List)
	}
	if l.If != nil {
		nodes = append(nodes, l.If)
	}
	return nodes
}

// SQL renders the comprehension.
func (l *ListComprehension) SQL() string {
	if l == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	l.writeSQL(buf)
	return buf.String()
}

func (l *ListComprehension) writeSQL(buf *bytes.Buffer) {
	if l == nil {
		return
	}
	buf.WriteByte('[')
	writeExpr(buf, l.Element)
	buf.WriteString(" FOR ")
	for i, v := range l.Vars {
		if i > 0 {
			buf.WriteString(", ")
		}
		v.writeSQL(buf)
	}
	buf.WriteString(" IN ")
	writeExpr(buf, l.List)
	if l.If != nil {
		buf.WriteString(" IF ")
		writeExpr(buf, l.If)
	}
	buf.WriteByte(']')
}

// PositionalReference is DuckDB's reference to a column of the FROM clause by
// position: #1 is the first column.
type PositionalReference struct {
	Position int
	Pos      models.Location // Source position of the "#"
}

func (r *PositionalReference) expressionNode()     {}
func (r PositionalReference) TokenLiteral() string { return "#" }

// Children returns nil: the reference has no child nodes.
func (r PositionalReference) Children() []Node { return nil }

// SQL renders the reference as #n.
func (r *PositionalReference) SQL() string {
	if r == nil {
		return ""
	}
	return "#" + strconv.Itoa(r.Position)
}

// writeLambda writes DuckDB's keyword lambda, LAMBDA x, y: body, from an
// expression whose Left holds the parameters.
func (b *BinaryExpression) writeLambda(buf *bytes.Buffer) {
	buf.WriteString("LAMBDA ")
	if params, ok := b.Left.(*TupleExpression); ok && params != nil {
		writeExprList(buf, params.Expressions)
	} else {
		writeExpr(buf, b.Left)
	}
	buf.WriteString(": ")
	writeExpr(buf, b.Right)
}

// DuckDBSelect holds the parts of a SELECT that only DuckDB has.
type DuckDBSelect struct {
	// FromFirst records a query written with its FROM clause first:
	// FROM t SELECT a WHERE b.
	FromFirst bool
	// NoSelect records a FromFirst query without a SELECT clause, which
	// returns every column; Columns then holds the implied *.
	NoSelect bool
	// LimitPercent records LIMIT n PERCENT (or n%).
	LimitPercent bool
	// PercentSign records a LimitPercent written n%.
	PercentSign bool
	// TableWord records a NoSelect query written TABLE t instead of FROM t.
	TableWord bool
	// WindowFirst records that the WINDOW clause precedes QUALIFY.
	WindowFirst bool
	// Sample is the USING SAMPLE clause.
	Sample *TableSampleClause
}

// duckDB returns the DuckDB parts of s for reading.
func (s *SelectStatement) duckDB() *DuckDBSelect {
	if s != nil && s.Extras != nil && s.Extras.DuckDB != nil {
		return s.Extras.DuckDB
	}
	return &noDuckDBSelect
}

var noDuckDBSelect DuckDBSelect

// EnsureDuckDB returns s.Extras.DuckDB, allocating it when it is absent.
func (s *SelectStatement) EnsureDuckDB() *DuckDBSelect {
	x := s.EnsureExtras()
	if x.DuckDB == nil {
		x.DuckDB = &DuckDBSelect{}
	}
	return x.DuckDB
}

// DuckDBTable holds the forms of a FROM entry that only DuckDB has.
type DuckDBTable struct {
	// Query is a derived table whose body is neither a SELECT, a set
	// operation nor VALUES: FROM (PIVOT t ON a), FROM (DESCRIBE t).
	Query Statement
	// File marks a file read directly, FROM 'data.parquet': the table's name
	// is the text of the string literal.
	File bool
}

var noDuckDBTable DuckDBTable

// duckDB returns the DuckDB forms of m for reading.
func (m *TableModifiers) duckDB() *DuckDBTable {
	if m.DuckDB != nil {
		return m.DuckDB
	}
	return &noDuckDBTable
}

// PivotStatement is a DuckDB PIVOT or UNPIVOT statement:
//
//	PIVOT t ON year USING sum(population) GROUP BY country
//	UNPIVOT t ON jan, feb INTO NAME month VALUE sales
//
// It is a query: it can be a CTE, a derived table or the operand of a set
// operation. The PIVOT clause of a FROM item is a PivotClause instead.
type PivotStatement struct {
	// With is the WITH clause before the statement.
	With *WithClause
	// Unpivot is set for UNPIVOT.
	Unpivot bool
	// LongKeyword records the synonym PIVOT_WIDER, or PIVOT_LONGER for
	// UNPIVOT.
	LongKeyword bool
	// Source is the table that is pivoted, and Joins what is joined to it.
	Source TableReference
	Joins  []JoinClause
	// On are the expressions whose values become columns (PIVOT), or the
	// columns that become rows (UNPIVOT).
	On []Expression
	// Using are the PIVOT aggregates.
	Using []Expression
	// GroupBy are the PIVOT grouping expressions.
	GroupBy []Expression
	// NameColumn and ValueColumns are the UNPIVOT output names of INTO NAME
	// n VALUE v; NameColumn is nil without INTO.
	NameColumn   *Identifier
	ValueColumns []*Identifier
	// Tail is the ORDER BY, LIMIT and OFFSET after the statement.
	Tail *QueryTail
	Pos  models.Location // Source position of the keyword
}

func (s *PivotStatement) statementNode()       {}
func (s *PivotStatement) queryExpressionNode() {}

// Keyword returns the statement keyword as written.
func (s *PivotStatement) Keyword() string {
	switch {
	case s.Unpivot && s.LongKeyword:
		return "PIVOT_LONGER"
	case s.Unpivot:
		return "UNPIVOT"
	case s.LongKeyword:
		return "PIVOT_WIDER"
	}
	return "PIVOT"
}

// TokenLiteral returns the statement keyword.
func (s PivotStatement) TokenLiteral() string { return s.Keyword() }

// Children returns the nodes of the statement in source order.
func (s *PivotStatement) Children() []Node {
	var nodes []Node
	if s.With != nil {
		nodes = append(nodes, s.With)
	}
	nodes = append(nodes, &s.Source)
	for i := range s.Joins {
		nodes = append(nodes, &s.Joins[i])
	}
	for _, list := range [][]Expression{s.On, s.Using, s.GroupBy} {
		nodes = append(nodes, nodifyExpressions(list)...)
	}
	if s.NameColumn != nil {
		nodes = append(nodes, s.NameColumn)
	}
	for _, c := range s.ValueColumns {
		nodes = append(nodes, c)
	}
	if s.Tail != nil {
		nodes = append(nodes, s.Tail)
	}
	return nodes
}

// SQL renders the statement.
func (s *PivotStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *PivotStatement) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	if s.With != nil {
		s.With.writeSQL(buf)
		buf.WriteByte(' ')
	}
	buf.WriteString(s.Keyword())
	buf.WriteByte(' ')
	writeOpenParens(buf, s.Joins)
	writeTableRef(buf, &s.Source)
	for i := range s.Joins {
		if !s.Joins[i].Comma {
			buf.WriteByte(' ')
		}
		writeJoin(buf, &s.Joins[i])
	}
	for _, part := range []struct {
		keyword string
		list    []Expression
	}{{" ON ", s.On}, {" USING ", s.Using}, {" GROUP BY ", s.GroupBy}} {
		if len(part.list) > 0 {
			buf.WriteString(part.keyword)
			writeExprList(buf, part.list)
		}
	}
	if s.NameColumn != nil {
		buf.WriteString(" INTO NAME ")
		s.NameColumn.writeSQL(buf)
		buf.WriteString(" VALUE ")
		for i, c := range s.ValueColumns {
			if i > 0 {
				buf.WriteString(", ")
			}
			c.writeSQL(buf)
		}
	}
	writeQueryTail(buf, s.Tail)
}

// CTEUsingKey is the USING KEY clause of a DuckDB recursive CTE: later rows
// replace earlier ones with the same key. A key may be an aggregate over the
// replaced rows, as in USING KEY (node, min(dist)).
type CTEUsingKey struct {
	Keys []Expression
}

// CTEUsingKeySQL renders " USING KEY (...)", with its keywords passed through
// kw.
func CTEUsingKeySQL(k *CTEUsingKey, kw func(string) string) string {
	if k == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteByte(' ')
	buf.WriteString(kw("USING KEY"))
	buf.WriteString(" (")
	writeExprList(buf, k.Keys)
	buf.WriteByte(')')
	return buf.String()
}

// ColumnMatchBy says how a DuckDB INSERT or MERGE action matches the columns of
// the source to those of the target.
type ColumnMatchBy uint8

const (
	// ColumnMatchDefault is a statement without a BY clause.
	ColumnMatchDefault ColumnMatchBy = iota
	// ColumnMatchName is BY NAME.
	ColumnMatchName
	// ColumnMatchPosition is BY POSITION.
	ColumnMatchPosition
)

// String returns "NAME", "POSITION" or "".
func (b ColumnMatchBy) String() string {
	switch b {
	case ColumnMatchName:
		return "NAME"
	case ColumnMatchPosition:
		return "POSITION"
	}
	return ""
}

// MarshalText writes the word after BY, so that JSON holds "NAME" and not a
// number.
func (b ColumnMatchBy) MarshalText() ([]byte, error) { return []byte(b.String()), nil }

// UnmarshalText reads what MarshalText writes.
func (b *ColumnMatchBy) UnmarshalText(text []byte) error {
	for v := ColumnMatchDefault; v <= ColumnMatchPosition; v++ {
		if v.String() == string(text) {
			*b = v
			return nil
		}
	}
	return fmt.Errorf("ast: unknown BY word %q", text)
}

// clause returns " BY NAME", " BY POSITION" or "".
func (b ColumnMatchBy) clause() string {
	if s := b.String(); s != "" {
		return " BY " + s
	}
	return ""
}

// MergeUsing is the USING (a, b) of a DuckDB MERGE, which matches the rows on
// equal columns.
type MergeUsing struct {
	Columns []*Identifier
}

func (u *MergeUsing) expressionNode() {}

// TokenLiteral returns "USING".
func (u MergeUsing) TokenLiteral() string { return "USING" }

// Children returns the columns.
func (u MergeUsing) Children() []Node {
	nodes := make([]Node, 0, len(u.Columns))
	for _, c := range u.Columns {
		nodes = append(nodes, c)
	}
	return nodes
}

// DuckDBMergeAction holds the parts of a MERGE action that only DuckDB has.
type DuckDBMergeAction struct {
	// AllColumns is an UPDATE or INSERT without a SET or VALUES list, which
	// takes every column of the source.
	AllColumns bool
	// By is the BY clause of an AllColumns action.
	By ColumnMatchBy
	// Star records the spelling UPDATE SET * or INSERT *.
	Star bool
	// ErrorMessage is the optional message of the ERROR action.
	ErrorMessage Expression
}

// InsertBySQL renders the " BY NAME" or " BY POSITION" of a DuckDB INSERT.
func InsertBySQL(i *InsertStatement, kw func(string) string) string {
	if by := i.extrasRO().By.clause(); by != "" {
		return kw(by)
	}
	return ""
}

// writeUsingSample writes " USING SAMPLE 10 PERCENT (method, seed)".
func writeUsingSample(w textWriter, s *TableSampleClause, kw func(string) string) {
	w.WriteByte(' ')
	w.WriteString(kw("USING SAMPLE"))
	if !s.SizeFirst && (s.Method != "" || s.Seed != nil || len(s.Args) != 1) {
		writeSampleBody(w, s, kw)
		return
	}
	writeSampleSizeFirst(w, s, kw)
}

// writeSampleSizeFirst writes " 10 PERCENT (method, seed)", DuckDB's other
// order of a sample clause.
func writeSampleSizeFirst(w textWriter, s *TableSampleClause, kw func(string) string) {
	for _, a := range s.Args {
		w.WriteByte(' ')
		w.WriteString(exprSQL(a))
	}
	writeSampleUnit(w, s, kw)
	if s.Method == "" {
		return
	}
	w.WriteString(" (")
	writeSampleMethod(w, s, kw)
	if s.Seed != nil {
		w.WriteString(", ")
		w.WriteString(exprSQL(s.Seed))
	}
	w.WriteByte(')')
}

// writeSampleUnit writes the unit of the size: "%", " PERCENT" or " ROWS".
func writeSampleUnit(w textWriter, s *TableSampleClause, kw func(string) string) {
	if s.PercentSign {
		w.WriteByte('%')
	} else if u := keywordOneOf(s.Unit, tableSampleUnits); u != "" {
		w.WriteByte(' ')
		w.WriteString(kw(strings.ToUpper(u)))
	}
}

func writeSampleMethod(w textWriter, s *TableSampleClause, kw func(string) string) {
	if isBareTableHint(s.Method) {
		w.WriteString(kw(strings.ToUpper(s.Method)))
	} else {
		writeBareOrQuoted(w, s.Method)
	}
}

// UsingSampleSQL renders the USING SAMPLE clause of s without a leading
// space, or "".
func UsingSampleSQL(s *SelectStatement, kw func(string) string) string {
	sample := s.duckDB().Sample
	if sample == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeUsingSample(buf, sample, kw)
	return buf.String()[1:]
}

func writeMergeUsing(w textWriter, cols []*Identifier, kw func(string) string) {
	w.WriteByte(' ')
	w.WriteString(kw("USING"))
	w.WriteString(" (")
	for i, c := range cols {
		if i > 0 {
			w.WriteString(", ")
		}
		w.WriteString(exprSQL(c))
	}
	w.WriteByte(')')
}

// MergeUsingSQL renders the USING (a, b) of a DuckDB MERGE without a leading
// space, or "" when the statement has an ON condition.
func MergeUsingSQL(m *MergeStatement, kw func(string) string) string {
	if m.Using == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeMergeUsing(buf, m.Using.Columns, kw)
	return buf.String()[1:]
}

// DuckDBMergeActionSQL renders the MERGE actions only DuckDB has: UPDATE and
// INSERT of every column, and ERROR. It returns "" for any other action.
func DuckDBMergeActionSQL(a *MergeAction, kw func(string) string) string {
	d := a.DuckDB
	switch {
	case a.ActionType == "ERROR":
		if d == nil || d.ErrorMessage == nil {
			return kw("ERROR")
		}
		return kw("ERROR") + " " + exprSQL(d.ErrorMessage)
	case d == nil || !d.AllColumns:
		return ""
	case a.ActionType == "UPDATE" && d.Star:
		return kw("UPDATE SET") + " *"
	case a.ActionType == "UPDATE":
		return kw("UPDATE" + d.By.clause())
	case a.ActionType == "INSERT" && d.Star:
		return kw("INSERT"+d.By.clause()) + " *"
	case a.ActionType == "INSERT":
		return kw("INSERT" + d.By.clause())
	}
	return ""
}

func releaseExpressionList(list []Expression, mode releaseMode) {
	for i := range list {
		releaseExpression(list[i], mode)
		list[i] = nil
	}
}

func releaseCTEUsingKey(cte *CommonTableExpr, mode releaseMode) {
	if cte.UsingKey != nil {
		releaseExpressionList(cte.UsingKey.Keys, mode)
		cte.UsingKey = nil
	}
}

// releasePivotStatement releases the nodes of s, which is not pooled itself,
// and clears it, so that a second visit releases nothing.
func releasePivotStatement(s *PivotStatement, mode releaseMode) {
	if s == nil {
		return
	}
	releaseWithClause(s.With, mode)
	releaseTableReference(&s.Source, mode)
	for i := range s.Joins {
		releaseTableReference(&s.Joins[i].Right, mode)
		releaseExpression(s.Joins[i].Condition, mode)
		releaseExpressionList(s.Joins[i].Using, mode)
	}
	releaseExpressionList(s.On, mode)
	releaseExpressionList(s.Using, mode)
	releaseExpressionList(s.GroupBy, mode)
	if s.NameColumn != nil {
		releaseExpression(s.NameColumn, mode)
	}
	for _, c := range s.ValueColumns {
		releaseExpression(c, mode)
	}
	s.Tail.release(mode)
	*s = PivotStatement{}
}

// releaseWithClause releases the CTE bodies of w.
func releaseWithClause(w *WithClause, mode releaseMode) {
	if w == nil {
		return
	}
	for _, cte := range w.CTEs {
		if cte != nil {
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
			releaseCTEUsingKey(cte, mode)
		}
	}
}
