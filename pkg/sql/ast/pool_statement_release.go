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

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// GetInsertStatement gets an InsertStatement from the pool
func GetInsertStatement() *InsertStatement {
	return insertStmtPool.Get().(*InsertStatement)
}

// PutInsertStatement returns an InsertStatement to the pool.
//
// Releases every pooled Expression/Statement reachable from the InsertStatement:
//   - With (CTEs + nested statements + scalar CTE expressions)
//   - Columns
//   - Output (SQL Server OUTPUT clause)
//   - Values (all rows, all cells)
//   - Query (INSERT ... SELECT — the nested QueryExpression)
//   - Returning
//   - OnConflict.Target, OnConflict.Action.DoUpdate (Column, Value), OnConflict.Action.Where
//   - OnDuplicateKey.Updates (Column, Value)
func PutInsertStatement(stmt *InsertStatement) {
	releaseInsertStatement(stmt, releaseAll)
}

// releaseInsertStatement implements PutInsertStatement. With releaseDrawn
// (ReleaseAST) the walk and field reset are the same, but the statement
// itself, which the parser never draws from the pool, is left to the GC.
func releaseInsertStatement(stmt *InsertStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	// ── WITH clause / CTEs ────────────────────────────────────────────
	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			if cte == nil {
				continue
			}
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseCTEUsingKey(cte, mode)
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
		}
		stmt.With.CTEs = nil
		stmt.With = nil
	}

	// ── Column list ───────────────────────────────────────────────────
	for i := range stmt.Columns {
		releaseExpression(stmt.Columns[i], mode)
		stmt.Columns[i] = nil
	}
	stmt.Columns = stmt.Columns[:0]

	// ── OUTPUT clause (SQL Server) ────────────────────────────────────
	for i := range stmt.Output {
		releaseExpression(stmt.Output[i], mode)
		stmt.Output[i] = nil
	}
	stmt.Output = nil // nil, as from the pool's New

	// ── VALUES (multi-row) ────────────────────────────────────────────
	for i := range stmt.Values {
		for j := range stmt.Values[i] {
			releaseExpression(stmt.Values[i][j], mode)
			stmt.Values[i][j] = nil
		}
		stmt.Values[i] = stmt.Values[i][:0]
	}
	stmt.Values = stmt.Values[:0]

	// ── Query (INSERT ... SELECT) ─────────────────────────────────────
	if stmt.Query != nil {
		// Query is a QueryExpression (Statement); dispatch via releaseStatement.
		releaseStatement(stmt.Query, mode)
		stmt.Query = nil
	}

	// ── RETURNING ──────────────────────────────────────────────────────
	for i := range stmt.Returning {
		releaseExpression(stmt.Returning[i], mode)
		stmt.Returning[i] = nil
	}
	stmt.Returning = nil // nil, as from the pool's New: callers see a fresh statement

	// ── ON CONFLICT (PostgreSQL) ──────────────────────────────────────
	if stmt.OnConflict != nil {
		for i := range stmt.OnConflict.Target {
			releaseExpression(stmt.OnConflict.Target[i], mode)
			stmt.OnConflict.Target[i] = nil
		}
		stmt.OnConflict.Target = nil
		for i := range stmt.OnConflict.Action.DoUpdate {
			releaseExpression(stmt.OnConflict.Action.DoUpdate[i].Column, mode)
			releaseExpression(stmt.OnConflict.Action.DoUpdate[i].Value, mode)
			stmt.OnConflict.Action.DoUpdate[i].Column = nil
			stmt.OnConflict.Action.DoUpdate[i].Value = nil
		}
		stmt.OnConflict.Action.DoUpdate = nil
		releaseExpression(stmt.OnConflict.Action.Where, mode)
		stmt.OnConflict.Action.Where = nil
		releaseExpression(stmt.OnConflict.TargetWhere, mode)
		stmt.OnConflict.TargetWhere = nil
		stmt.OnConflict = nil
	}

	// ── ON DUPLICATE KEY UPDATE (MySQL) ───────────────────────────────
	if stmt.OnDuplicateKey != nil {
		for i := range stmt.OnDuplicateKey.Updates {
			releaseExpression(stmt.OnDuplicateKey.Updates[i].Column, mode)
			releaseExpression(stmt.OnDuplicateKey.Updates[i].Value, mode)
			stmt.OnDuplicateKey.Updates[i].Column = nil
			stmt.OnDuplicateKey.Updates[i].Value = nil
		}
		stmt.OnDuplicateKey.Updates = nil
		stmt.OnDuplicateKey = nil
	}

	stmt.TableName = ""
	stmt.Pos = models.Location{}
	stmt.DefaultValues = false
	stmt.SetSyntax = false
	stmt.EmptyColumnList = false
	if stmt.Extras != nil {
		releaseInsertDialectFields(stmt.Extras, mode)
		stmt.Extras = nil
	}

	// Return to pool
	if mode == releaseAll {
		insertStmtPool.Put(stmt)
	}
}

// GetUpdateStatement gets an UpdateStatement from the pool
func GetUpdateStatement() *UpdateStatement {
	return updateStmtPool.Get().(*UpdateStatement)
}

// PutUpdateStatement returns an UpdateStatement to the pool.
//
// Releases every pooled Expression/Statement reachable from the UpdateStatement:
//   - With (CTEs + nested statements + scalar CTE expressions)
//   - Assignments (Column, Value)
//   - From (TableReference.Subquery, TableFunc, Pivot, MatchRecognize, TimeTravel, ForSystemTime)
//   - Where
//   - Returning
func PutUpdateStatement(stmt *UpdateStatement) {
	releaseUpdateStatement(stmt, releaseAll)
}

// releaseUpdateStatement implements PutUpdateStatement. With releaseDrawn
// (ReleaseAST) the walk and field reset are the same, but the statement
// itself, which the parser never draws from the pool, is left to the GC.
func releaseUpdateStatement(stmt *UpdateStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	// ── WITH clause / CTEs ────────────────────────────────────────────
	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			if cte == nil {
				continue
			}
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseCTEUsingKey(cte, mode)
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
		}
		stmt.With.CTEs = nil
		stmt.With = nil
	}

	// ── SET assignments ───────────────────────────────────────────────
	for i := range stmt.Assignments {
		releaseExpression(stmt.Assignments[i].Column, mode)
		releaseExpression(stmt.Assignments[i].Value, mode)
		stmt.Assignments[i].Column = nil
		stmt.Assignments[i].Value = nil
	}
	stmt.Assignments = stmt.Assignments[:0]

	// ── FROM table references ─────────────────────────────────────────
	for i := range stmt.From {
		releaseTableReference(&stmt.From[i], mode)
	}
	stmt.From = nil // nil, as from the pool's New

	// ── WHERE ──────────────────────────────────────────────────────────
	releaseExpression(stmt.Where, mode)
	stmt.Where = nil

	// ── RETURNING ──────────────────────────────────────────────────────
	for i := range stmt.Returning {
		releaseExpression(stmt.Returning[i], mode)
		stmt.Returning[i] = nil
	}
	stmt.Returning = nil // nil, as from the pool's New: callers see a fresh statement

	// ── Scalars ────────────────────────────────────────────────────────
	stmt.TableName = ""
	stmt.Alias = ""
	stmt.Pos = models.Location{}
	stmt.TableNameQuote, stmt.AliasQuote = 0, 0
	stmt.tableNameDots = 0
	if stmt.Extras != nil {
		releaseDMLTargetFields(stmt.Extras, mode)
		stmt.Extras = nil
	}

	// Return to pool
	if mode == releaseAll {
		updateStmtPool.Put(stmt)
	}
}

// GetDeleteStatement gets a DeleteStatement from the pool
func GetDeleteStatement() *DeleteStatement {
	return deleteStmtPool.Get().(*DeleteStatement)
}

// PutDeleteStatement returns a DeleteStatement to the pool.
//
// Releases every pooled Expression/Statement reachable from the DeleteStatement:
//   - With (CTEs + nested statements + scalar CTE expressions)
//   - Using (TableReference subqueries, TableFunc, Pivot, MatchRecognize, TimeTravel, ForSystemTime)
//   - Where
//   - Returning
func PutDeleteStatement(stmt *DeleteStatement) {
	releaseDeleteStatement(stmt, releaseAll)
}

// releaseDeleteStatement implements PutDeleteStatement. With releaseDrawn
// (ReleaseAST) the walk and field reset are the same, but the statement
// itself, which the parser never draws from the pool, is left to the GC.
func releaseDeleteStatement(stmt *DeleteStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	// ── WITH clause / CTEs ────────────────────────────────────────────
	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			if cte == nil {
				continue
			}
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseCTEUsingKey(cte, mode)
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
		}
		stmt.With.CTEs = nil
		stmt.With = nil
	}

	// ── USING table references (PostgreSQL) ───────────────────────────
	for i := range stmt.Using {
		releaseTableReference(&stmt.Using[i], mode)
	}
	stmt.Using = nil // nil, as from the pool's New

	// ── BEFORE SYSTEM_TIME (MariaDB DELETE HISTORY) ───────────────────
	releaseExpression(stmt.BeforeSystemTime, mode)
	stmt.BeforeSystemTime = nil

	// ── WHERE ──────────────────────────────────────────────────────────
	releaseExpression(stmt.Where, mode)
	stmt.Where = nil

	// ── RETURNING ──────────────────────────────────────────────────────
	for i := range stmt.Returning {
		releaseExpression(stmt.Returning[i], mode)
		stmt.Returning[i] = nil
	}
	stmt.Returning = nil // nil, as from the pool's New: callers see a fresh statement

	// ── Scalars ────────────────────────────────────────────────────────
	stmt.TableName = ""
	stmt.Alias = ""
	stmt.Pos = models.Location{}
	for i := range stmt.From {
		releaseTableReference(&stmt.From[i], mode)
	}
	stmt.From = nil
	stmt.TableNameQuote, stmt.AliasQuote = 0, 0
	stmt.tableNameDots = 0
	stmt.NoFrom = false
	if stmt.Extras != nil {
		releaseDMLTargetFields(stmt.Extras, mode)
		stmt.Extras = nil
	}

	// Return to pool
	if mode == releaseAll {
		deleteStmtPool.Put(stmt)
	}
}

// GetSelectStatement gets a SelectStatement from the pool
func GetSelectStatement() *SelectStatement {
	stmt := selectStmtPool.Get().(*SelectStatement)
	stmt.Columns = stmt.Columns[:0]
	stmt.OrderBy = stmt.OrderBy[:0]
	return stmt
}

// PutSelectStatement returns a SelectStatement to the pool.
//
// Uses iterative cleanup via PutExpression to handle deeply nested expressions.
// This function MUST release every pooled Expression/Node reachable from the
// SelectStatement; missing fields cause silent pool leaks that defeat the
// 60-80% memory reduction target and degrade hit-rate below 95%.
//
// Coverage (v1.14.0+ — comprehensive audit):
//   - With (CTEs + their nested statements + scalar CTE expressions)
//   - Top.Count
//   - DistinctOnColumns
//   - Columns
//   - From (TableReference.Subquery, TableFunc, Pivot.AggregateFunction, MatchRecognize)
//   - Joins (Right TableRef, Condition; Left is a non-owning copy, never released)
//   - ArrayJoin (element Exprs)
//   - PrewhereClause
//   - Sample (size and offset expressions)
//   - Where
//   - GroupBy
//   - Having
//   - Qualify
//   - StartWith / ConnectBy.Condition
//   - Windows (PartitionBy + OrderBy expressions + FrameClause bounds)
//   - OrderBy
//   - Fetch / For (no Expression children, just zero)
//   - Settings (QuerySetting.Value)
//   - Limit / Offset (*int — no release needed)
func PutSelectStatement(stmt *SelectStatement) {
	releaseSelectStatement(stmt, releaseAll)
}

// releaseSelectStatement implements PutSelectStatement. With releaseDrawn
// (ReleaseAST) the walk and field reset are the same, but the statement
// itself, which the parser never draws from the pool, is left to the GC.
func releaseSelectStatement(stmt *SelectStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	// ── WITH clause / CTEs ────────────────────────────────────────────
	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			if cte == nil {
				continue
			}
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseCTEUsingKey(cte, mode)
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
		}
		stmt.With.CTEs = nil
		stmt.With = nil
	}

	// ── TOP clause ─────────────────────────────────────────────────────
	if stmt.Top != nil {
		releaseExpression(stmt.Top.Count, mode)
		stmt.Top.Count = nil
		stmt.Top = nil
	}

	// ── DISTINCT ON columns ────────────────────────────────────────────
	for i := range stmt.DistinctOnColumns {
		releaseExpression(stmt.DistinctOnColumns[i], mode)
		stmt.DistinctOnColumns[i] = nil
	}
	stmt.DistinctOnColumns = nil // nil, as from the pool's New

	// ── SELECT list columns ────────────────────────────────────────────
	for i := range stmt.Columns {
		releaseExpression(stmt.Columns[i], mode)
		stmt.Columns[i] = nil
	}
	stmt.Columns = stmt.Columns[:0]

	// ── FROM table references (Subquery, TableFunc, Pivot, MatchRecognize) ─
	for i := range stmt.From {
		releaseTableReference(&stmt.From[i], mode)
	}
	stmt.From = nil // nil, as from the pool's New

	// ── JOINs ──────────────────────────────────────────────────────────
	// Left is never released: the parser builds Joins[0].Left as a value
	// copy of From[0] (sharing its Subquery/TableFunc/Pivot/TimeTravel/
	// MatchRecognize pointers) and later Lefts as synthetic name-only
	// references, so releasing it would Put the derived-table subquery
	// twice. Right, Condition and Using are uniquely owned. Zeroing the whole
	// JoinClause also clears Pos and drops the Left copy's pointers so the
	// pooled statement does not retain them.
	for i := range stmt.Joins {
		releaseTableReference(&stmt.Joins[i].Right, mode)
		releaseExpression(stmt.Joins[i].Condition, mode)
		releaseExpression(stmt.Joins[i].MatchCondition, mode)
		for _, u := range stmt.Joins[i].Using {
			releaseExpression(u, mode)
		}
		stmt.Joins[i] = JoinClause{}
	}
	stmt.Joins = nil // nil, as from the pool's New

	// ── ARRAY JOIN (ClickHouse) ────────────────────────────────────────
	if stmt.ArrayJoin != nil {
		for i := range stmt.ArrayJoin.Elements {
			releaseExpression(stmt.ArrayJoin.Elements[i].Expr, mode)
			stmt.ArrayJoin.Elements[i].Expr = nil
			stmt.ArrayJoin.Elements[i].Alias = ""
		}
		stmt.ArrayJoin.Elements = nil
		stmt.ArrayJoin = nil
	}

	// ── PREWHERE / WHERE / HAVING / QUALIFY / START WITH ───────────────
	releaseExpression(stmt.PrewhereClause, mode)
	stmt.PrewhereClause = nil
	releaseExpression(stmt.Where, mode)
	stmt.Where = nil
	releaseExpression(stmt.Having, mode)
	stmt.Having = nil
	releaseExpression(stmt.Qualify, mode)
	stmt.Qualify = nil
	releaseExpression(stmt.StartWith, mode)
	stmt.StartWith = nil

	// ── CONNECT BY ─────────────────────────────────────────────────────
	if stmt.ConnectBy != nil {
		releaseExpression(stmt.ConnectBy.Condition, mode)
		stmt.ConnectBy.Condition = nil
		stmt.ConnectBy = nil
	}

	// ── SAMPLE ────────────────────────────────────────────────────────
	releaseSampleClause(stmt.Sample, mode)
	stmt.Sample = nil

	// ── GROUP BY ───────────────────────────────────────────────────────
	for i := range stmt.GroupBy {
		releaseExpression(stmt.GroupBy[i], mode)
		stmt.GroupBy[i] = nil
	}
	stmt.GroupBy = nil // nil, as from the pool's New

	// ── WINDOWS (PartitionBy, OrderBy, FrameClause bounds) ─────────────
	for i := range stmt.Windows {
		w := &stmt.Windows[i]
		for j := range w.PartitionBy {
			releaseExpression(w.PartitionBy[j], mode)
			w.PartitionBy[j] = nil
		}
		w.PartitionBy = w.PartitionBy[:0]
		for j := range w.OrderBy {
			releaseExpression(w.OrderBy[j].Expression, mode)
			w.OrderBy[j].Expression = nil
		}
		w.OrderBy = w.OrderBy[:0]
		if w.FrameClause != nil {
			releaseExpression(w.FrameClause.Start.Value, mode)
			w.FrameClause.Start.Value = nil
			if w.FrameClause.End != nil {
				releaseExpression(w.FrameClause.End.Value, mode)
				w.FrameClause.End.Value = nil
				w.FrameClause.End = nil
			}
			w.FrameClause = nil
		}
		w.Name = ""
		w.BaseWindow = ""
		w.NameQuote = 0
		w.BaseWindowQuote = 0
	}
	stmt.Windows = nil // nil, as from the pool's New

	// ── ORDER BY ───────────────────────────────────────────────────────
	for i := range stmt.OrderBy {
		releaseExpression(stmt.OrderBy[i].Expression, mode)
		stmt.OrderBy[i].Expression = nil
		if c := stmt.OrderBy[i].Collate; c != nil {
			releaseExpression(c, mode)
			stmt.OrderBy[i].Collate = nil
		}
		if wf := stmt.OrderBy[i].WithFill; wf != nil {
			releaseExpression(wf.From, mode)
			releaseExpression(wf.To, mode)
			releaseExpression(wf.Step, mode)
			stmt.OrderBy[i].WithFill = nil
		}
	}
	stmt.OrderBy = stmt.OrderBy[:0]

	// ── LIMIT / OFFSET (*int - no Expression) ──────────────────────────
	stmt.Limit = nil
	stmt.Offset = nil

	// ── FETCH / FOR ────────────────────────────────────────────────────
	if stmt.Fetch != nil {
		releaseExpression(stmt.Fetch.FetchExpr, mode)
	}
	stmt.Fetch = nil
	for f := stmt.For; f != nil; f = f.Next {
		releaseExpression(f.Wait, mode)
	}
	stmt.For = nil

	// ── INTO, LIMIT BY, FOR JSON/XML, OPTION, ... (select_ext.go) ──────
	releaseSelectExt(stmt, mode)

	// ── ClickHouse SETTINGS ────────────────────────────────────────────
	for i := range stmt.Settings {
		releaseExpression(stmt.Settings[i].Value, mode)
		stmt.Settings[i] = QuerySetting{}
	}
	stmt.Settings = nil // nil, as from the pool's New

	// ── Scalars ────────────────────────────────────────────────────────
	stmt.TableName = ""
	stmt.Distinct = false
	stmt.Pos = models.Location{}

	// Return to pool
	if mode == releaseAll {
		selectStmtPool.Put(stmt)
	}
}

// releaseTableReference releases all pooled Expression/Statement references
// reachable from a TableReference. Zero-copies the TableReference back to a
// clean state suitable for pool reuse.
func releaseTableReference(tr *TableReference, mode releaseMode) {
	if tr == nil {
		return
	}
	// Subquery is itself a *SelectStatement — recurse through the statement
	// dispatcher to release every nested pool reference.
	if tr.Subquery != nil {
		releaseSelectStatement(tr.Subquery, mode)
		tr.Subquery = nil
	}
	// SetSubquery is a set-operation body: release its operands.
	if tr.SetSubquery != nil {
		releaseSetOperationOperands(tr.SetSubquery, mode)
		tr.SetSubquery = nil
	}
	// TableFunc is a *FunctionCall — release as expression.
	if tr.TableFunc != nil {
		releaseExpression(tr.TableFunc, mode)
		tr.TableFunc = nil
	}
	// Pivot.AggregateFunction and ExtraAggregates hold Expressions.
	if tr.Pivot != nil {
		releasePivotExtensions(tr.Pivot, mode)
		releaseExpression(tr.Pivot.AggregateFunction, mode)
		tr.Pivot.AggregateFunction = nil
		for i := range tr.Pivot.ExtraAggregates {
			releaseExpression(tr.Pivot.ExtraAggregates[i].Function, mode)
			tr.Pivot.ExtraAggregates[i].Function = nil
		}
		tr.Pivot.ExtraAggregates = nil
		tr.Pivot = nil
	}
	if tr.Unpivot != nil {
		releaseExpressionList(tr.Unpivot.InExpressions, mode)
		tr.Unpivot = nil
	}
	// MatchRecognize carries PartitionBy / OrderBy / Measures / Definitions.
	if tr.MatchRecognize != nil {
		mr := tr.MatchRecognize
		for i := range mr.PartitionBy {
			releaseExpression(mr.PartitionBy[i], mode)
			mr.PartitionBy[i] = nil
		}
		mr.PartitionBy = mr.PartitionBy[:0]
		for i := range mr.OrderBy {
			releaseExpression(mr.OrderBy[i].Expression, mode)
			mr.OrderBy[i].Expression = nil
		}
		mr.OrderBy = mr.OrderBy[:0]
		for i := range mr.Measures {
			releaseExpression(mr.Measures[i].Expr, mode)
			mr.Measures[i].Expr = nil
			mr.Measures[i].Alias = ""
		}
		mr.Measures = mr.Measures[:0]
		for i := range mr.Definitions {
			releaseExpression(mr.Definitions[i].Condition, mode)
			mr.Definitions[i].Condition = nil
			mr.Definitions[i].Name = ""
		}
		mr.Definitions = mr.Definitions[:0]
		tr.MatchRecognize = nil
	}
	// TimeTravel carries Named map of Expressions + Chained clauses.
	if tr.TimeTravel != nil {
		releaseTimeTravelClause(tr.TimeTravel, mode)
		tr.TimeTravel = nil
	}
	// ForSystemTime carries Point/Start/End expressions.
	if tr.ForSystemTime != nil {
		releaseExpression(tr.ForSystemTime.Point, mode)
		releaseExpression(tr.ForSystemTime.Start, mode)
		releaseExpression(tr.ForSystemTime.End, mode)
		tr.ForSystemTime.Point = nil
		tr.ForSystemTime.Start = nil
		tr.ForSystemTime.End = nil
		tr.ForSystemTime = nil
	}
	releaseTableFactorModifiers(tr, mode)
	tr.Name = ""
	tr.Alias = ""
	tr.NameQuote = 0
	tr.AliasQuote = 0
	tr.Lateral = false
	tr.Final = false
	tr.AliasAS = false
	tr.TableHints = nil
	tr.WithOrdinality = false
	tr.Stage = false
	tr.ColumnAliases = nil // not pooled: a plain string list
}

// releaseSetOperationOperands releases the operands of a set operation held by
// a derived table (TableReference.SetSubquery) and clears its operand links.
// SetOperation itself is not pooled. Long chains such as a UNION b UNION c are
// left-deep, so the left spine is walked iteratively; recursion happens only
// for a Right operand that is itself a set operation, which the parser
// produces only for a parenthesized operand and so is bounded by
// MaxRecursionDepth.
func releaseSetOperationOperands(s *SetOperation, mode releaseMode) {
	for s != nil {
		s.Tail.release(mode)
		s.Tail = nil
		if right, ok := s.Right.(*SetOperation); ok {
			releaseSetOperationOperands(right, mode)
		} else {
			releaseStatement(s.Right, mode)
		}
		s.Right = nil
		left := s.Left
		s.Left = nil
		next, ok := left.(*SetOperation)
		if !ok {
			releaseStatement(left, mode)
			return
		}
		s = next
	}
}

// releaseValues releases the expressions of a VALUES table constructor (a
// statement, set operand, CTE body or derived table) and clears its rows.
// Values itself is not pooled.
func releaseValues(v *Values, mode releaseMode) {
	if v == nil {
		return
	}
	for _, row := range v.Rows {
		for i := range row {
			releaseExpression(row[i], mode)
			row[i] = nil
		}
	}
	v.Rows = nil
	if v.Tail != nil {
		v.Tail.release(mode)
		v.Tail = nil
	}
}

// ============================================================
// DDL Statement Pool Functions
// ============================================================

// GetCreateTableStatement gets a CreateTableStatement from the pool.
func GetCreateTableStatement() *CreateTableStatement {
	stmt := createTableStmtPool.Get().(*CreateTableStatement)
	stmt.Columns = stmt.Columns[:0]
	stmt.Constraints = stmt.Constraints[:0]
	stmt.Inherits = stmt.Inherits[:0]
	stmt.Options = stmt.Options[:0]
	return stmt
}

// PutCreateTableStatement returns a CreateTableStatement to the pool.
// It recursively releases any nested expressions (column defaults, check constraints, etc.).
func PutCreateTableStatement(stmt *CreateTableStatement) {
	releaseCreateTableStatement(stmt, releaseAll)
}

// releaseCreateTableStatement implements PutCreateTableStatement. Under
// releaseDrawn (ReleaseAST, issue #556) only the drawn node types are
// returned and the statement itself, which the parser allocates with a plain
// composite literal, is left to the GC.
func releaseCreateTableStatement(stmt *CreateTableStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	// Release expressions embedded in column definitions
	for i := range stmt.Columns {
		for j := range stmt.Columns[i].Constraints {
			releaseColumnConstraint(&stmt.Columns[i].Constraints[j], mode)
		}
		stmt.Columns[i].Constraints = stmt.Columns[i].Constraints[:0]
		stmt.Columns[i].Name = ""
		stmt.Columns[i].Type = ""
		stmt.Columns[i].NameQuote = 0
	}
	stmt.Columns = stmt.Columns[:0]

	// Release expressions in table constraints
	for i := range stmt.Constraints {
		releaseTableConstraint(&stmt.Constraints[i], mode)
	}
	stmt.Constraints = stmt.Constraints[:0]

	// Release expressions in PartitionBy
	if stmt.PartitionBy != nil {
		for i, expr := range stmt.PartitionBy.Boundary {
			releaseExpression(expr, mode)
			stmt.PartitionBy.Boundary[i] = nil
		}
		stmt.PartitionBy.Boundary = stmt.PartitionBy.Boundary[:0]
		releasePartitionByExtras(stmt.PartitionBy, mode)
		stmt.PartitionBy.Columns = stmt.PartitionBy.Columns[:0]
		stmt.PartitionBy.Type = ""
		stmt.PartitionBy = nil
	}

	// Release expressions in PartitionDefinitions
	for i := range stmt.Partitions {
		for j, expr := range stmt.Partitions[i].Values {
			releaseExpression(expr, mode)
			stmt.Partitions[i].Values[j] = nil
		}
		releaseExpression(stmt.Partitions[i].LessThan, mode)
		releaseExpression(stmt.Partitions[i].From, mode)
		releaseExpression(stmt.Partitions[i].To, mode)
		for j, expr := range stmt.Partitions[i].InValues {
			releaseExpression(expr, mode)
			stmt.Partitions[i].InValues[j] = nil
		}
		stmt.Partitions[i].Values = stmt.Partitions[i].Values[:0]
		stmt.Partitions[i].InValues = stmt.Partitions[i].InValues[:0]
		stmt.Partitions[i].LessThan = nil
		stmt.Partitions[i].From = nil
		stmt.Partitions[i].To = nil
		stmt.Partitions[i].Name = ""
		stmt.Partitions[i].NameQuote = 0
		stmt.Partitions[i].Type = ""
		stmt.Partitions[i].Tablespace = ""
	}
	stmt.Partitions = stmt.Partitions[:0]

	stmt.Inherits = stmt.Inherits[:0]

	stmt.Options = resetTableOptions(stmt.Options, mode)
	resetCreateTableExtras(&stmt.CreateTableExtras, mode)

	// Reset scalar fields
	stmt.IfNotExists = false
	stmt.Temporary = false
	stmt.Name = ""
	stmt.WithoutRowID = false
	stmt.WithSystemVersioning = false
	stmt.PeriodDefinitions = nil
	stmt.NameQuote = 0
	stmt.nameDots = 0

	if mode == releaseAll {
		createTableStmtPool.Put(stmt)
	}
}

// GetAlterTableStatement gets an AlterTableStatement from the pool.
func GetAlterTableStatement() *AlterTableStatement {
	stmt := alterTableStmtPool.Get().(*AlterTableStatement)
	stmt.Actions = stmt.Actions[:0]
	return stmt
}

// PutAlterTableStatement returns an AlterTableStatement to the pool.
// It recursively releases nested expressions in column definitions and constraints.
func PutAlterTableStatement(stmt *AlterTableStatement) {
	if stmt == nil {
		return
	}

	for i := range stmt.Actions {
		// Release nested ColumnDef expressions
		if stmt.Actions[i].ColumnDef != nil {
			for j := range stmt.Actions[i].ColumnDef.Constraints {
				releaseColumnConstraint(&stmt.Actions[i].ColumnDef.Constraints[j], releaseAll)
			}
			stmt.Actions[i].ColumnDef.Constraints = stmt.Actions[i].ColumnDef.Constraints[:0]
			stmt.Actions[i].ColumnDef = nil
		}
		// Release nested TableConstraint expressions
		if stmt.Actions[i].Constraint != nil {
			releaseTableConstraint(stmt.Actions[i].Constraint, releaseAll)
			stmt.Actions[i].Constraint = nil
		}
		stmt.Actions[i].Type = ""
		stmt.Actions[i].ColumnName = ""
	}
	stmt.Actions = stmt.Actions[:0]
	stmt.Table = ""

	alterTableStmtPool.Put(stmt)
}

// GetMergeStatement gets a MergeStatement from the pool.
func GetMergeStatement() *MergeStatement {
	stmt := mergeStmtPool.Get().(*MergeStatement)
	stmt.WhenClauses = stmt.WhenClauses[:0]
	stmt.Output = stmt.Output[:0]
	return stmt
}

// PutMergeStatement returns a MergeStatement to the pool.
// It recursively releases nested expressions in WHEN clauses, OUTPUT and
// RETURNING, and the statements of a derived-table source or target.
func PutMergeStatement(stmt *MergeStatement) {
	releaseMergeStatement(stmt, releaseAll)
}

// releaseMergeStatement implements PutMergeStatement. With releaseDrawn
// (ReleaseAST) the walk and field reset are the same, but only the node
// types the parser draws from pools are returned: the parser allocates a
// MergeStatement with a plain composite literal, so the statement itself is
// left to the GC (issue #556).
func releaseMergeStatement(stmt *MergeStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			if cte == nil {
				continue
			}
			releaseStatement(cte.Statement, mode)
			cte.Statement = nil
			releaseCTEUsingKey(cte, mode)
			releaseExpression(cte.ScalarExpr, mode)
			cte.ScalarExpr = nil
		}
		stmt.With.CTEs = nil
		stmt.With = nil
	}

	// Release OnCondition
	releaseExpression(stmt.OnCondition, mode)
	stmt.OnCondition = nil

	// Release WHEN clause expressions
	for i := range stmt.WhenClauses {
		if stmt.WhenClauses[i] == nil {
			continue
		}
		releaseExpression(stmt.WhenClauses[i].Condition, mode)
		stmt.WhenClauses[i].Condition = nil
		if stmt.WhenClauses[i].Action != nil {
			for j := range stmt.WhenClauses[i].Action.SetClauses {
				releaseExpression(stmt.WhenClauses[i].Action.SetClauses[j].Value, mode)
				stmt.WhenClauses[i].Action.SetClauses[j].Value = nil
				stmt.WhenClauses[i].Action.SetClauses[j].Column = ""
				stmt.WhenClauses[i].Action.SetClauses[j].ColumnQuote = 0
				stmt.WhenClauses[i].Action.SetClauses[j].Tuple = nil
			}
			stmt.WhenClauses[i].Action.SetClauses = stmt.WhenClauses[i].Action.SetClauses[:0]
			for j, expr := range stmt.WhenClauses[i].Action.Values {
				releaseExpression(expr, mode)
				stmt.WhenClauses[i].Action.Values[j] = nil
			}
			stmt.WhenClauses[i].Action.Values = stmt.WhenClauses[i].Action.Values[:0]
			stmt.WhenClauses[i].Action.Columns = stmt.WhenClauses[i].Action.Columns[:0]
			stmt.WhenClauses[i].Action.ColumnQuotes = nil
			stmt.WhenClauses[i].Action.ActionType = ""
			stmt.WhenClauses[i].Action.DefaultValues = false
			stmt.WhenClauses[i].Action.InsertRow = false
			if d := stmt.WhenClauses[i].Action.DuckDB; d != nil {
				releaseExpression(d.ErrorMessage, mode)
				stmt.WhenClauses[i].Action.DuckDB = nil
			}
			releaseExpression(stmt.WhenClauses[i].Action.Where, mode)
			stmt.WhenClauses[i].Action.Where = nil
			releaseExpression(stmt.WhenClauses[i].Action.DeleteWhere, mode)
			stmt.WhenClauses[i].Action.DeleteWhere = nil
			stmt.WhenClauses[i].Action = nil
		}
		stmt.WhenClauses[i].Type = ""
		stmt.WhenClauses[i] = nil
	}
	stmt.WhenClauses = stmt.WhenClauses[:0]
	if stmt.Using != nil {
		for _, c := range stmt.Using.Columns {
			releaseExpression(c, mode)
		}
		stmt.Using = nil
	}

	// Release OUTPUT expressions
	for i, expr := range stmt.Output {
		releaseExpression(expr, mode)
		stmt.Output[i] = nil
	}
	stmt.Output = stmt.Output[:0]
	if stmt.OutputInto != nil {
		for _, e := range stmt.OutputInto.Columns {
			releaseExpression(e, mode)
		}
		stmt.OutputInto = nil
	}
	for i, expr := range stmt.Returning {
		releaseExpression(expr, mode)
		stmt.Returning[i] = nil
	}
	stmt.Returning = nil // nil, as from the pool's New: callers see a fresh statement

	// Release and reset TargetTable / SourceTable. A derived-table source
	// (USING (SELECT ...) AS s) owns a subquery statement.
	releaseTableReference(&stmt.TargetTable, mode)
	releaseTableReference(&stmt.SourceTable, mode)
	stmt.TargetTable = TableReference{}
	stmt.SourceTable = TableReference{}
	stmt.TargetAlias = ""
	stmt.SourceAlias = ""
	stmt.TargetAliasQuote = 0
	stmt.SourceAliasQuote = 0
	stmt.TargetAliasAS, stmt.SourceAliasAS = false, false

	if mode == releaseAll {
		mergeStmtPool.Put(stmt)
	}
}

// GetReplaceStatement gets a ReplaceStatement from the pool.
func GetReplaceStatement() *ReplaceStatement {
	stmt := replaceStmtPool.Get().(*ReplaceStatement)
	stmt.Columns = stmt.Columns[:0]
	stmt.Values = stmt.Values[:0]
	return stmt
}

// PutReplaceStatement returns a ReplaceStatement to the pool.
// It recursively releases nested column and value expressions.
func PutReplaceStatement(stmt *ReplaceStatement) {
	releaseReplaceStatement(stmt, releaseAll)
}

// releaseReplaceStatement implements PutReplaceStatement. The parser draws
// ReplaceStatement from its pool, so the statement is always returned, but
// under releaseDrawn (ReleaseAST, issue #556) only the drawn node types
// nested in it are: an embedded query is released with the same mode instead
// of putting never-drawn SelectStatements into their pools.
func releaseReplaceStatement(stmt *ReplaceStatement, mode releaseMode) {
	if stmt == nil {
		return
	}

	for i := range stmt.Columns {
		releaseExpression(stmt.Columns[i], mode)
		stmt.Columns[i] = nil
	}
	stmt.Columns = stmt.Columns[:0]

	for i := range stmt.Values {
		for j := range stmt.Values[i] {
			releaseExpression(stmt.Values[i][j], mode)
			stmt.Values[i][j] = nil
		}
		stmt.Values[i] = stmt.Values[i][:0]
	}
	stmt.Values = stmt.Values[:0]

	if stmt.Query != nil {
		releaseStatement(stmt.Query, mode)
		stmt.Query = nil
	}
	for i := range stmt.Returning {
		releaseExpression(stmt.Returning[i], mode)
		stmt.Returning[i] = nil
	}
	stmt.Returning = nil // nil, as from the pool's New: callers see a fresh statement
	stmt.SetSyntax = false
	stmt.NoInto, stmt.EmptyColumnList = false, false
	stmt.TableNameQuote = 0
	stmt.tableNameDots = 0
	stmt.TableName = ""

	replaceStmtPool.Put(stmt)
}

// releaseTimeTravelClause walks a TimeTravelClause graph, releasing every
// Expression stored in Named maps and every chained sub-clause. Chained
// cycles are not possible because the parser builds a tree, but we still
// guard against nil to be defensive.
func releaseTimeTravelClause(c *TimeTravelClause, mode releaseMode) {
	if c == nil {
		return
	}
	for k, v := range c.Named {
		releaseExpression(v, mode)
		delete(c.Named, k)
	}
	for _, ch := range c.Chained {
		releaseTimeTravelClause(ch, mode)
	}
	c.Chained = nil
	c.Named = nil
	c.Kind = ""
}
