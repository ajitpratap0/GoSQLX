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

// PipeQuery is a BigQuery or ClickHouse query followed by |>
// operators, each of which takes the rows of the step before it.
//
//	FROM orders |> WHERE total > 10 |> AGGREGATE COUNT(*) AS n GROUP BY region
//	SELECT a FROM t |> ORDER BY a |> LIMIT 10
//
// The query starts either with a FROM clause of its own (From and Joins, with
// a leading WITH clause in With) or with another query (Query). A leading
// WITH clause of a query in Query stays on that query's first SELECT. A bare
// FROM query, FROM t, has no operators.
type PipeQuery struct {
	// With is the WITH clause written before a leading FROM or before a
	// query in parentheses.
	With *WithClause
	// Query is the query the pipe starts from: a SELECT, a set operation or
	// a parenthesized pipe query. nil for a query that starts with FROM.
	Query QueryExpression
	// From and Joins are the tables of a query that starts with FROM.
	From  []TableReference
	Joins []JoinClause
	// Operators are the |> operators in the order written.
	Operators    []PipeOperator
	Settings     []QuerySetting // ClickHouse settings after the last step
	OutputFormat string         // ClickHouse FORMAT name
	// FromOmitted reports a query that starts with an aliased query instead
	// of FROM: (SELECT 1 AS a) AS t |> .... From holds that derived table.
	FromOmitted bool
	// Parens counts the parentheses written around the whole query, as in
	// (FROM t |> WHERE a) |> LIMIT 1.
	Parens int
	// Pos is the position of the FROM keyword, or of the start of Query.
	Pos models.Location
}

// PipeOperatorKind names a pipe operator.
type PipeOperatorKind uint8

// The pipe operators BigQuery documents. PipeWindow is the deprecated form of
// PipeExtend for window functions.
const (
	PipeSelect PipeOperatorKind = iota + 1
	PipeExtend
	PipeWindow
	PipeSet
	PipeDrop
	PipeRename
	PipeAs
	PipeWhere
	PipeAggregate
	PipeDistinct
	PipeJoin
	PipeCall
	PipeOrderBy
	PipeLimit
	PipeSetOperation
	PipeTableSample
	PipeWith
	PipePivot
	PipeUnpivot
	PipeMatchRecognize
	PipeArrayJoin
	PipeOffset
)

var pipeOperatorNames = [...]string{
	PipeSelect:         "SELECT",
	PipeExtend:         "EXTEND",
	PipeWindow:         "WINDOW",
	PipeSet:            "SET",
	PipeDrop:           "DROP",
	PipeRename:         "RENAME",
	PipeAs:             "AS",
	PipeWhere:          "WHERE",
	PipeAggregate:      "AGGREGATE",
	PipeDistinct:       "DISTINCT",
	PipeJoin:           "JOIN",
	PipeCall:           "CALL",
	PipeOrderBy:        "ORDER BY",
	PipeLimit:          "LIMIT",
	PipeSetOperation:   "UNION",
	PipeTableSample:    "TABLESAMPLE",
	PipeWith:           "WITH",
	PipePivot:          "PIVOT",
	PipeUnpivot:        "UNPIVOT",
	PipeMatchRecognize: "MATCH_RECOGNIZE",
	PipeArrayJoin:      "ARRAY JOIN",
	PipeOffset:         "OFFSET",
}

// String returns the keyword of the operator, "" for an unknown kind.
func (k PipeOperatorKind) String() string {
	if int(k) < len(pipeOperatorNames) {
		return pipeOperatorNames[k]
	}
	return ""
}

// PipeOperator is one |> step of a PipeQuery. Kind says which of the other
// fields are used.
type PipeOperator struct {
	Kind PipeOperatorKind
	// Distinct is the DISTINCT of |> SELECT DISTINCT.
	Distinct   bool
	All        bool // explicit ClickHouse |> SELECT ALL
	GroupByAll bool // ClickHouse |> AGGREGATE ... GROUP BY ALL
	// SelectAs is the AS STRUCT / AS VALUE of |> SELECT.
	SelectAs SelectShape
	// GroupAndOrder reports GROUP AND ORDER BY in |> AGGREGATE, which also
	// sorts the result by the grouping columns.
	GroupAndOrder bool
	// Expressions are the items of SELECT, EXTEND and WINDOW, and the column
	// names of DROP. RENAME a AS b holds an AliasedExpression per column.
	Expressions []Expression
	// Assignments are the column = value items of SET.
	Assignments []UpdateExpression
	// Condition is the predicate of WHERE.
	Condition Expression
	// Aggregates and GroupBy are the two lists of AGGREGATE.
	Aggregates []PipeItem
	GroupBy    []PipeItem
	// Windows is the WINDOW clause of SELECT.
	Windows []WindowSpec
	// Join is the JOIN of the step. Its Left is empty: the rows on the left
	// are those of the step before.
	Join      *JoinClause
	MoreJoins []JoinClause     // ClickHouse joins in the same step
	ArrayJoin *ArrayJoinClause // ClickHouse |> ARRAY JOIN
	// Call is the table function of CALL.
	Call *FunctionCall
	// OrderBy is the list of ORDER BY.
	OrderBy     []OrderByExpression
	Interpolate *InterpolateClause // ClickHouse ORDER BY ... WITH FILL INTERPOLATE
	// Limit and Offset are the row counts of LIMIT.
	Limit  Expression
	Offset Expression
	// SetOperation is the operator of a UNION, INTERSECT or EXCEPT step and
	// Queries its operands.
	SetOperation *PipeSetOperator
	Queries      []Statement
	// With holds the common table expressions of WITH.
	With *WithClause
	// TableSample, Pivot, Unpivot and MatchRecognize are the clauses of the
	// operators of the same name.
	TableSample    *TableSampleClause
	Pivot          *PivotClause
	Unpivot        *UnpivotClause
	MatchRecognize *MatchRecognizeClause
	// Alias is the name AS gives to the rows, or the alias of CALL, PIVOT,
	// UNPIVOT and MATCH_RECOGNIZE.
	Alias      string
	AliasQuote NameQuote
	// Pos is the position of the |> token.
	Pos models.Location
}

// PipeSetOperator is the operator of a |> UNION, |> INTERSECT or |> EXCEPT
// step.
type PipeSetOperator struct {
	Operator string // UNION, INTERSECT or EXCEPT
	All      bool
	Distinct bool
	// ColumnMatch is the BY NAME / CORRESPONDING part, nil when absent.
	ColumnMatch *SetColumnMatch
	BareQuery   bool // ClickHouse operand written without parentheses
}

// PipeItem is an item of |> AGGREGATE or of its GROUP BY: an expression,
// which may have an alias, and an optional sort direction that also orders
// the result.
type PipeItem struct {
	Expression Expression
	Order      PipeItemOrder
	// NullsFirst is nil without NULLS FIRST / NULLS LAST.
	NullsFirst *bool
}

// PipeItemOrder is the sort direction of a PipeItem.
type PipeItemOrder uint8

// Sort directions of a PipeItem.
const (
	PipeItemUnordered PipeItemOrder = iota
	PipeItemAscending
	PipeItemDescending
)

// SetColumnMatch says how a set operation matches the columns of its operands
// when that is not by position: BY NAME (BigQuery, Snowflake) or
// CORRESPONDING (BigQuery).
type SetColumnMatch struct {
	// Mode is the INNER, FULL [OUTER] or LEFT [OUTER] written before the
	// operator (BigQuery).
	Mode SetColumnMode
	// Outer reports that OUTER was written after FULL or LEFT.
	Outer bool
	// ByName reports BY NAME.
	ByName bool
	// Corresponding and Strict report [STRICT] CORRESPONDING.
	Corresponding bool
	Strict        bool
	// Columns is the list of BY NAME ON (...) or CORRESPONDING BY (...).
	Columns []Expression
}

// SetColumnMode is the join-like mode of a set operation that matches its
// columns by name.
type SetColumnMode uint8

// Modes of a set operation that matches columns by name.
const (
	SetColumnsDefault SetColumnMode = iota
	SetColumnsInner
	SetColumnsFull
	SetColumnsLeft
)

func (q *PipeQuery) statementNode()       {}
func (q *PipeQuery) queryExpressionNode() {}

// TokenLiteral returns the first keyword of the query.
func (q PipeQuery) TokenLiteral() string {
	if q.Query != nil {
		return q.Query.TokenLiteral()
	}
	return "FROM"
}

// Children returns the WITH clause, the leading query or its tables and joins,
// and the operators.
func (q PipeQuery) Children() []Node {
	nodes := make([]Node, 0, 2+len(q.From)+len(q.Joins)+len(q.Operators))
	if q.With != nil {
		nodes = append(nodes, q.With)
	}
	if q.Query != nil {
		nodes = append(nodes, q.Query)
	}
	for i := range q.From {
		nodes = append(nodes, &q.From[i])
	}
	for i := range q.Joins {
		nodes = append(nodes, &q.Joins[i])
	}
	for i := range q.Operators {
		nodes = append(nodes, &q.Operators[i])
	}
	return appendSettingValues(nodes, q.Settings)
}

// TokenLiteral returns the operator's keyword.
func (o PipeOperator) TokenLiteral() string { return o.Kind.String() }

// Children returns the expressions, tables and queries of the step.
func (o PipeOperator) Children() []Node {
	var nodes []Node
	if o.With != nil {
		nodes = append(nodes, o.With)
	}
	nodes = append(nodes, nodifyExpressions(o.Expressions)...)
	for i := range o.Assignments {
		nodes = append(nodes, &o.Assignments[i])
	}
	if o.Condition != nil {
		nodes = append(nodes, o.Condition)
	}
	for i := range o.Aggregates {
		nodes = append(nodes, &o.Aggregates[i])
	}
	for i := range o.GroupBy {
		nodes = append(nodes, &o.GroupBy[i])
	}
	for i := range o.Windows {
		nodes = append(nodes, &o.Windows[i])
	}
	if o.Join != nil {
		nodes = append(nodes, o.Join)
	}
	for i := range o.MoreJoins {
		nodes = append(nodes, &o.MoreJoins[i])
	}
	nodes = appendArrayJoinChildren(nodes, o.ArrayJoin)
	if o.Call != nil {
		nodes = append(nodes, o.Call)
	}
	for i := range o.OrderBy {
		nodes = append(nodes, &o.OrderBy[i])
	}
	if o.Interpolate != nil {
		nodes = append(nodes, o.Interpolate)
	}
	if o.Limit != nil {
		nodes = append(nodes, o.Limit)
	}
	if o.Offset != nil {
		nodes = append(nodes, o.Offset)
	}
	if o.SetOperation != nil && o.SetOperation.ColumnMatch != nil {
		nodes = append(nodes, o.SetOperation.ColumnMatch)
	}
	for _, q := range o.Queries {
		if q != nil {
			nodes = append(nodes, q)
		}
	}
	if o.TableSample != nil {
		nodes = append(nodes, o.TableSample)
	}
	if o.Pivot != nil {
		nodes = append(nodes, o.Pivot)
	}
	if o.Unpivot != nil {
		nodes = append(nodes, o.Unpivot)
	}
	if o.MatchRecognize != nil {
		nodes = append(nodes, o.MatchRecognize)
	}
	return nodes
}

// TokenLiteral returns "" (the item has no keyword of its own).
func (i PipeItem) TokenLiteral() string { return "" }

// Children returns the item's expression.
func (i PipeItem) Children() []Node {
	if i.Expression == nil {
		return nil
	}
	return []Node{i.Expression}
}

// TokenLiteral returns BY NAME or CORRESPONDING.
func (m SetColumnMatch) TokenLiteral() string {
	if m.Corresponding {
		return "CORRESPONDING"
	}
	return "BY NAME"
}

// Children returns the listed columns.
func (m SetColumnMatch) Children() []Node { return nodifyExpressions(m.Columns) }

// Prefix returns the keywords written before the set operator: "", "INNER",
// "FULL", "FULL OUTER", "LEFT" or "LEFT OUTER".
func (m *SetColumnMatch) Prefix() string {
	if m == nil {
		return ""
	}
	var mode string
	switch m.Mode {
	case SetColumnsInner:
		return "INNER"
	case SetColumnsFull:
		mode = "FULL"
	case SetColumnsLeft:
		mode = "LEFT"
	default:
		return ""
	}
	if m.Outer {
		return mode + " OUTER"
	}
	return mode
}

// Suffix returns the keywords written after the set operator and its
// quantifier, without the column list: "", "BY NAME", "CORRESPONDING" or
// "STRICT CORRESPONDING".
func (m *SetColumnMatch) Suffix() string {
	switch {
	case m == nil:
		return ""
	case m.Corresponding && m.Strict:
		return "STRICT CORRESPONDING"
	case m.Corresponding:
		return "CORRESPONDING"
	case m.ByName:
		return "BY NAME"
	}
	return ""
}

// PipeStyle tells the pipe query writer how to render nested nodes. The
// embedded DDLStyle carries keyword casing and the separator between steps.
// A nil function uses the node's SQL form.
type PipeStyle struct {
	DDLStyle
	TableRef    func(*TableReference) string
	Join        func(*JoinClause) string
	With        func(*WithClause) string
	Columns     func([]Expression) string
	OrderBy     func([]OrderByExpression) string
	Window      func(*WindowSpec) string
	ArrayJoin   func(*ArrayJoinClause) string
	Interpolate func(*InterpolateClause) string
}

// SQL returns the query as written: FROM t |> WHERE a > 1 |> LIMIT 10.
func (q *PipeQuery) SQL() string {
	if q == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	q.writeSQL(buf)
	return buf.String()
}

func (q *PipeQuery) writeSQL(buf *bytes.Buffer) {
	if q != nil {
		q.write(buf, &PipeStyle{})
	}
}

// PipeQuerySQL returns q rendered with style st.
func PipeQuerySQL(q *PipeQuery, st PipeStyle) string {
	if q == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	q.write(buf, &st)
	return buf.String()
}

func (st *PipeStyle) writeTable(buf *bytes.Buffer, t *TableReference) {
	if st.TableRef != nil {
		buf.WriteString(st.TableRef(t))
		return
	}
	writeTableRef(buf, t)
}

func (st *PipeStyle) writeJoin(buf *bytes.Buffer, j *JoinClause) {
	if st.Join != nil {
		buf.WriteString(st.Join(j))
		return
	}
	writeJoin(buf, j)
}

func (st *PipeStyle) writeWith(buf *bytes.Buffer, w *WithClause) {
	if st.With != nil {
		buf.WriteString(st.With(w))
		return
	}
	w.writeSQL(buf)
}

func (st *PipeStyle) writeColumns(buf *bytes.Buffer, list []Expression) {
	if st.Columns != nil {
		buf.WriteString(st.Columns(list))
		return
	}
	writeExprList(buf, list)
}

func (st *PipeStyle) writeOrderBy(buf *bytes.Buffer, list []OrderByExpression) {
	if st.OrderBy != nil {
		buf.WriteString(st.OrderBy(list))
		return
	}
	writeOrderBy(buf, list)
}

func (st *PipeStyle) writeAlias(buf *bytes.Buffer, o *PipeOperator) {
	if o.Alias == "" {
		return
	}
	buf.WriteByte(' ')
	st.writeKw(buf, "AS ")
	writeTableAliasQ(buf, o.Alias, st.nq(o.AliasQuote))
}

func (q *PipeQuery) write(buf *bytes.Buffer, st *PipeStyle) {
	writeRepeated(buf, '(', q.Parens)
	if q.With != nil {
		st.writeWith(buf, q.With)
		buf.WriteString(st.sep())
	}
	if q.Query != nil {
		st.writeStmt(buf, q.Query)
	} else if q.FromOmitted && len(q.From) == 1 && len(q.Joins) == 0 {
		// The grammar needs AS here: (SELECT 1 AS a) AS t |> ....
		ref := q.From[0]
		ref.Alias = ""
		st.writeTable(buf, &ref)
		if q.From[0].Alias != "" {
			st.writeKw(buf, " AS ")
			writeTableAliasQ(buf, q.From[0].Alias, st.nq(q.From[0].AliasQuote))
		}
	} else {
		st.writeKw(buf, "FROM ")
		writeOpenParens(buf, q.Joins)
		for i := range q.From {
			if i > 0 {
				buf.WriteString(", ")
			}
			st.writeTable(buf, &q.From[i])
		}
		for i := range q.Joins {
			if !q.Joins[i].Comma {
				buf.WriteString(st.sep())
			}
			st.writeJoin(buf, &q.Joins[i])
		}
	}
	for i := range q.Operators {
		buf.WriteString(st.sep())
		buf.WriteString("|> ")
		q.Operators[i].write(buf, st)
	}
	if len(q.Settings) > 0 {
		buf.WriteString(st.sep())
		st.writeKw(buf, "SETTINGS ")
		writeQuerySettings(buf, q.Settings)
	}
	if name := FormatNameText(q.OutputFormat); name != "" {
		buf.WriteString(st.sep())
		st.writeKw(buf, "FORMAT ")
		buf.WriteString(name)
	}
	writeRepeated(buf, ')', q.Parens)
}

func (o *PipeOperator) write(buf *bytes.Buffer, st *PipeStyle) {
	switch o.Kind {
	case PipeSetOperation:
		o.writeSetOperation(buf, st)
		return
	case PipeJoin:
		if o.Join != nil {
			st.writeJoin(buf, o.Join)
		}
		for i := range o.MoreJoins {
			buf.WriteString(st.sep())
			st.writeJoin(buf, &o.MoreJoins[i])
		}
		return
	case PipeArrayJoin:
		if o.ArrayJoin != nil {
			if st.ArrayJoin != nil {
				buf.WriteString(st.ArrayJoin(o.ArrayJoin))
			} else {
				o.ArrayJoin.writeSQL(buf)
			}
		}
		return
	case PipeWith:
		if o.With != nil {
			st.writeWith(buf, o.With)
		}
		return
	case PipeTableSample:
		if o.TableSample != nil {
			var sb strings.Builder
			writeTableSample(&sb, o.TableSample, st.kw)
			writePiece(buf, sb.String())
		}
		return
	case PipePivot:
		writePiece(buf, PivotSQL(o.Pivot, st.kw))
		st.writeAlias(buf, o)
		return
	case PipeUnpivot:
		writePiece(buf, UnpivotSQL(o.Unpivot, st.kw))
		st.writeAlias(buf, o)
		return
	case PipeMatchRecognize:
		writePiece(buf, MatchRecognizeSQL(o.MatchRecognize, st.kw))
		st.writeAlias(buf, o)
		return
	}
	st.writeKw(buf, o.Kind.String())
	switch o.Kind {
	case PipeSelect:
		buf.WriteByte(' ')
		if o.Distinct {
			st.writeKw(buf, "DISTINCT ")
		} else if o.All {
			st.writeKw(buf, "ALL ")
		}
		if t := SelectAsText(o.SelectAs); t != "" {
			st.writeKw(buf, t)
			buf.WriteByte(' ')
		}
		st.writeColumns(buf, o.Expressions)
		for i := range o.Windows {
			w := &o.Windows[i]
			if i == 0 {
				buf.WriteByte(' ')
				st.writeKw(buf, "WINDOW ")
			} else {
				buf.WriteString(", ")
			}
			writeNameQ(buf, w.Name, st.nq(w.NameQuote))
			buf.WriteByte(' ')
			st.writeKw(buf, "AS")
			buf.WriteString(" (")
			if st.Window != nil {
				buf.WriteString(st.Window(w))
			} else {
				writeWindowSpec(buf, w.BaseWindow, w.BaseWindowQuote, w)
			}
			buf.WriteByte(')')
		}
	case PipeExtend, PipeWindow, PipeDrop, PipeRename:
		buf.WriteByte(' ')
		st.writeColumns(buf, o.Expressions)
	case PipeSet:
		for i := range o.Assignments {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteByte(' ')
			st.writeExpr(buf, o.Assignments[i].Column)
			buf.WriteString(" = ")
			st.writeExpr(buf, o.Assignments[i].Value)
		}
	case PipeAs:
		buf.WriteByte(' ')
		writeTableAliasQ(buf, o.Alias, st.nq(o.AliasQuote))
	case PipeWhere:
		buf.WriteByte(' ')
		st.writeExpr(buf, o.Condition)
	case PipeAggregate:
		o.writeAggregate(buf, st)
	case PipeCall:
		if o.Call != nil {
			buf.WriteByte(' ')
			st.writeExpr(buf, o.Call)
		}
		st.writeAlias(buf, o)
	case PipeOrderBy:
		buf.WriteByte(' ')
		st.writeOrderBy(buf, o.OrderBy)
		if o.Interpolate != nil {
			if st.Interpolate != nil {
				buf.WriteString(st.Interpolate(o.Interpolate))
			} else {
				writeInterpolate(buf, o.Interpolate)
			}
		}
	case PipeOffset:
		buf.WriteByte(' ')
		st.writeExpr(buf, o.Offset)
	case PipeLimit:
		buf.WriteByte(' ')
		st.writeExpr(buf, o.Limit)
		if o.Offset != nil {
			buf.WriteByte(' ')
			st.writeKw(buf, "OFFSET ")
			st.writeExpr(buf, o.Offset)
		}
	}
}

func (o *PipeOperator) writeAggregate(buf *bytes.Buffer, st *PipeStyle) {
	writePipeItems(buf, o.Aggregates, st)
	if o.GroupByAll {
		st.writeKw(buf, " GROUP BY ALL")
		return
	}
	if len(o.GroupBy) == 0 {
		return
	}
	buf.WriteByte(' ')
	if o.GroupAndOrder {
		st.writeKw(buf, "GROUP AND ORDER BY")
	} else {
		st.writeKw(buf, "GROUP BY")
	}
	writePipeItems(buf, o.GroupBy, st)
}

func writePipeItems(buf *bytes.Buffer, items []PipeItem, st *PipeStyle) {
	for i := range items {
		it := &items[i]
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteByte(' ')
		st.writeExpr(buf, it.Expression)
		switch it.Order {
		case PipeItemAscending:
			buf.WriteByte(' ')
			st.writeKw(buf, "ASC")
		case PipeItemDescending:
			buf.WriteByte(' ')
			st.writeKw(buf, "DESC")
		}
		if it.NullsFirst != nil {
			buf.WriteByte(' ')
			if *it.NullsFirst {
				st.writeKw(buf, "NULLS FIRST")
			} else {
				st.writeKw(buf, "NULLS LAST")
			}
		}
	}
}

func (o *PipeOperator) writeSetOperation(buf *bytes.Buffer, st *PipeStyle) {
	op := o.SetOperation
	if op == nil {
		return
	}
	// SetOperationKeyword checks the operator, so that a hand-built one
	// cannot add SQL text.
	text, _ := SetOperationKeyword(&SetOperation{
		Operator: op.Operator, All: op.All, Distinct: op.Distinct, ColumnMatch: op.ColumnMatch,
	}, "")
	st.writeKw(buf, text)
	writeSetMatchColumns(buf, op.ColumnMatch, st.DDLStyle)
	if op.BareQuery && len(o.Queries) == 1 {
		buf.WriteByte(' ')
		st.writeStmt(buf, o.Queries[0])
		return
	}
	for i, q := range o.Queries {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(" (")
		st.writeStmt(buf, q)
		buf.WriteByte(')')
	}
}

// SetMatchColumnsSQL returns the column list of a set operation that matches
// columns by name, with a leading space: " ON (a, b)" or " BY (a, b)"; ""
// when there is none.
func SetMatchColumnsSQL(m *SetColumnMatch, st DDLStyle) string {
	if m == nil || len(m.Columns) == 0 {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeSetMatchColumns(buf, m, st)
	return buf.String()
}

func writeSetMatchColumns(buf *bytes.Buffer, m *SetColumnMatch, st DDLStyle) {
	if m == nil || len(m.Columns) == 0 {
		return
	}
	buf.WriteByte(' ')
	if m.Corresponding {
		st.writeKw(buf, "BY")
	} else {
		st.writeKw(buf, "ON")
	}
	buf.WriteString(" (")
	st.writeExprList(buf, m.Columns)
	buf.WriteByte(')')
}

// writePiece writes a clause that starts with a space without that space.
func writePiece(buf *bytes.Buffer, s string) {
	if s != "" && s[0] == ' ' {
		s = s[1:]
	}
	buf.WriteString(s)
}

// releasePipeQuery releases the nodes of q and clears them. PipeQuery itself
// is not pooled.
func releasePipeQuery(q *PipeQuery, mode releaseMode) {
	if q == nil {
		return
	}
	releaseSelectStatement(&SelectStatement{With: q.With, From: q.From, Joins: q.Joins}, mode)
	q.With, q.From, q.Joins = nil, nil, nil
	for i := range q.Settings {
		releaseExpression(q.Settings[i].Value, mode)
	}
	q.Settings = nil
	if q.Query != nil {
		releaseStatement(q.Query, mode)
		q.Query = nil
	}
	for i := range q.Operators {
		o := &q.Operators[i]
		s := &SelectStatement{
			With: o.With, Columns: o.Expressions, Where: o.Condition,
			Windows: o.Windows, OrderBy: o.OrderBy,
		}
		if o.Join != nil {
			s.Joins = append([]JoinClause{*o.Join}, o.MoreJoins...)
		}
		s.ArrayJoin = o.ArrayJoin
		if o.Interpolate != nil {
			s.EnsureExtras().Interpolate = o.Interpolate
		}
		s.From = []TableReference{{Pivot: o.Pivot, MatchRecognize: o.MatchRecognize}}
		if o.Call != nil {
			s.From[0].TableFunc = o.Call
		}
		if o.TableSample != nil {
			s.From[0].Modifiers = &TableModifiers{TableSample: o.TableSample}
		}
		releaseSelectStatement(s, mode) // s is a scratch SELECT holding the step's clauses
		releaseExpression(o.Limit, mode)
		releaseExpression(o.Offset, mode)
		for j := range o.Assignments {
			releaseExpression(o.Assignments[j].Column, mode)
			releaseExpression(o.Assignments[j].Value, mode)
		}
		for j := range o.Aggregates {
			releaseExpression(o.Aggregates[j].Expression, mode)
		}
		for j := range o.GroupBy {
			releaseExpression(o.GroupBy[j].Expression, mode)
		}
		if o.SetOperation != nil {
			releaseSetColumnMatch(o.SetOperation.ColumnMatch, mode)
		}
		for _, sub := range o.Queries {
			releaseStatement(sub, mode)
		}
		*o = PipeOperator{}
	}
	q.Operators = nil
}

func releaseSetColumnMatch(m *SetColumnMatch, mode releaseMode) {
	if m == nil {
		return
	}
	for i := range m.Columns {
		releaseExpression(m.Columns[i], mode)
		m.Columns[i] = nil
	}
	m.Columns = nil
}
