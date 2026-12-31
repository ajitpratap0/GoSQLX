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

package transform

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ReplaceTable returns a Rule that replaces all occurrences of a table name
// throughout a SELECT, UPDATE, or DELETE statement. The replacement covers:
//   - FROM clause table references
//   - JOIN clause left and right table references
//   - Function-call table references whose function name matches, such as
//     FROM my_udtf(1) or ClickHouse FROM numbers(10); the arguments are kept
//   - Column qualifiers (table.column identifiers in SELECT list, WHERE, ORDER BY)
//   - The table name field of UPDATE and DELETE statements, and everything
//     else those statements name tables in: further targets and JOINs
//     (MySQL multi-table forms), UPDATE ... FROM, DELETE ... FROM / USING,
//     and column qualifiers in SET, OUTPUT, ORDER BY and RETURNING
//   - Subquery FROM/JOIN references (recursively)
//
// Matching is case-insensitive. This is useful for renaming tables, routing
// queries to shards, or switching between environments.
//
// Parameters:
//   - oldName: The table name to replace (case-insensitive)
//   - newName: The replacement table name
//
// Returns ErrUnsupportedStatement for INSERT or DDL statements.
func ReplaceTable(oldName, newName string) Rule {
	return RuleFunc(func(stmt ast.Statement) error {
		switch s := stmt.(type) {
		case *ast.SelectStatement:
			replaceTableInFrom(s.From, oldName, newName)
			replaceTableInJoins(s.Joins, oldName, newName)
			for i, col := range s.Columns {
				s.Columns[i] = replaceTableInExpr(col, oldName, newName)
			}
			s.Where = replaceTableInExpr(s.Where, oldName, newName)
			for i, ob := range s.OrderBy {
				s.OrderBy[i].Expression = replaceTableInExpr(ob.Expression, oldName, newName)
			}
			return nil
		case *ast.UpdateStatement:
			replaceTableInUpdate(s, oldName, newName)
			return nil
		case *ast.DeleteStatement:
			replaceTableInDelete(s, oldName, newName)
			return nil
		default:
			return &ErrUnsupportedStatement{Transform: "ReplaceTable", Got: stmtTypeName(stmt)}
		}
	})
}

// AddTableAlias returns a Rule that assigns an alias to a specific table in a
// SELECT, UPDATE, or DELETE statement. For SELECT statements the alias is applied
// to the matching FROM or JOIN entry and its column qualifiers. For UPDATE and
// DELETE it is applied wherever the statement names the table (the target, further
// targets, JOINs, FROM / USING lists) and the column qualifiers that named the
// table are renamed to the alias, because a table with an alias can no longer
// be referred to by its name. In DELETE t FROM t JOIN ... the target is renamed
// to the alias as well. A table that appears more than once in the same scope
// (a self join) is an error, since one alias cannot name both.
//
// Parameters:
//   - tableName: The table to alias (case-insensitive match)
//   - alias: The alias to assign
//
// Returns ErrUnsupportedStatement for INSERT or DDL statements.
func AddTableAlias(tableName, alias string) Rule {
	return RuleFunc(func(stmt ast.Statement) error {
		switch s := stmt.(type) {
		case *ast.SelectStatement:
			return addAliasToSelect(s, tableName, alias)
		case *ast.UpdateStatement:
			return addAliasToUpdate(s, tableName, alias)
		case *ast.DeleteStatement:
			return addAliasToDelete(s, tableName, alias)
		default:
			return &ErrUnsupportedStatement{Transform: "AddTableAlias", Got: stmtTypeName(stmt)}
		}
	})
}

// QualifyColumns returns a Rule that prefixes every unqualified column reference
// in a SELECT statement's column list and WHERE clause with tableName. Only
// identifiers that have no existing table qualifier and whose name is not the
// wildcard "*" are modified.
//
// This is useful when merging standalone column lists into multi-table queries to
// avoid ambiguous column reference errors.
//
// Parameters:
//   - tableName: The qualifier to prepend to unqualified identifiers
//
// Returns ErrUnsupportedStatement for non-SELECT statements.
func QualifyColumns(tableName string) Rule {
	return RuleFunc(func(stmt ast.Statement) error {
		sel, err := getSelect(stmt, "QualifyColumns")
		if err != nil {
			return err
		}
		for i, col := range sel.Columns {
			sel.Columns[i] = qualifyExpr(col, tableName)
		}
		if sel.Where != nil {
			sel.Where = qualifyExpr(sel.Where, tableName)
		}
		return nil
	})
}

func replaceTableInFrom(from []ast.TableReference, old, new string) {
	for i := range from {
		renameTableRef(&from[i], old, new)
	}
}

func replaceTableInJoins(joins []ast.JoinClause, old, new string) {
	for i := range joins {
		renameTableRef(&joins[i].Right, old, new)
		renameTableRef(&joins[i].Left, old, new)
		joins[i].Condition = replaceTableInExpr(joins[i].Condition, old, new)
	}
}

// renameTableRef renames ref when its Name matches old (case-insensitive).
// A function-call table reference (FROM my_udtf(1), FROM numbers(10)) is
// rendered from ref.TableFunc, so the call is renamed too when its name
// matches; the arguments are kept.
func renameTableRef(ref *ast.TableReference, old, new string) {
	if g := ast.TableRefJoinGroup(ref); g != nil {
		// A parenthesized join group names no table itself; rename inside.
		replaceTableInFrom(g.Tables, old, new)
		replaceTableInJoins(g.Joins, old, new)
		return
	}
	if !strings.EqualFold(ref.Name, old) {
		return
	}
	ref.Name = new
	ref.NameQuote = replacedNameQuote(ref.NameQuote)
	if ref.TableFunc != nil && strings.EqualFold(ref.TableFunc.Name, old) {
		ref.TableFunc.Name = new
		ref.TableFunc.NameQuote = replacedNameQuote(ref.TableFunc.NameQuote)
	}
}

// replacedNameQuote returns the NameQuote for a name that a transform has
// replaced: the new name is written as the caller gave it (quoted only when
// its content needs it), so the delimited parts recorded for the old name
// are dropped; the source's delimiter style is kept.
func replacedNameQuote(q ast.NameQuote) ast.NameQuote {
	if !q.HasStyle() {
		return 0
	}
	return ast.NameQuoteOf(q.Style())
}

// replacedQualifierQuote returns the NameQuote of a column reference whose
// table qualifier a transform has replaced: the column's own mark (part 0)
// is kept and the marks of the old qualifier's parts are dropped.
func replacedQualifierQuote(q ast.NameQuote) ast.NameQuote {
	out := replacedNameQuote(q).WithBareHash(q.BareHash())
	if q.Part(0) {
		out = out.WithPart(0)
	}
	return out
}

// walkExpr recursively walks all expression types and applies fn to each expression.
// It handles all known AST expression types that can contain sub-expressions,
// and recurses into subqueries (SelectStatements) where applicable.
func walkExpr(expr ast.Expression, fn func(ast.Expression) ast.Expression) ast.Expression {
	if expr == nil {
		return nil
	}
	// Apply fn first (pre-order), then recurse into children.
	expr = fn(expr)
	switch e := expr.(type) {
	case *ast.BinaryExpression:
		e.Left = walkExpr(e.Left, fn)
		e.Right = walkExpr(e.Right, fn)
		if e.Extras != nil {
			e.Extras.Escape = walkExpr(e.Extras.Escape, fn)
		}
	case *ast.AtTimeZoneExpression:
		e.Expr = walkExpr(e.Expr, fn)
		e.Zone = walkExpr(e.Zone, fn)
	case *ast.CollateExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.AnyAllExpression:
		e.Expr = walkExpr(e.Expr, fn)
		e.Array = walkExpr(e.Array, fn)
		for i := range e.List {
			e.List[i] = walkExpr(e.List[i], fn)
		}
	case *ast.IsPredicateExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.TernaryExpression:
		e.Cond = walkExpr(e.Cond, fn)
		e.Then = walkExpr(e.Then, fn)
		e.Else = walkExpr(e.Else, fn)
	case *ast.AliasedExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.UnaryExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.ParenthesizedExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.FieldAccessExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.CastExpression:
		e.Expr = walkExpr(e.Expr, fn)
	case *ast.BetweenExpression:
		e.Expr = walkExpr(e.Expr, fn)
		e.Lower = walkExpr(e.Lower, fn)
		e.Upper = walkExpr(e.Upper, fn)
	case *ast.InExpression:
		e.Expr = walkExpr(e.Expr, fn)
		for i := range e.List {
			e.List[i] = walkExpr(e.List[i], fn)
		}
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.SubqueryExpression:
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.ExistsExpression:
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.AnyExpression:
		e.Expr = walkExpr(e.Expr, fn)
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.AllExpression:
		e.Expr = walkExpr(e.Expr, fn)
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.CaseExpression:
		e.Value = walkExpr(e.Value, fn)
		for i := range e.WhenClauses {
			e.WhenClauses[i].Condition = walkExpr(e.WhenClauses[i].Condition, fn)
			e.WhenClauses[i].Result = walkExpr(e.WhenClauses[i].Result, fn)
		}
		e.ElseClause = walkExpr(e.ElseClause, fn)
	case *ast.FunctionCall:
		for i := range e.Arguments {
			e.Arguments[i] = walkExpr(e.Arguments[i], fn)
		}
		e.Filter = walkExpr(e.Filter, fn)
	case *ast.ListExpression:
		for i := range e.Values {
			e.Values[i] = walkExpr(e.Values[i], fn)
		}
	case *ast.TupleExpression:
		for i := range e.Expressions {
			e.Expressions[i] = walkExpr(e.Expressions[i], fn)
		}
	case *ast.ExtractExpression:
		e.Source = walkExpr(e.Source, fn)
	case *ast.PositionExpression:
		e.Substr = walkExpr(e.Substr, fn)
		e.Str = walkExpr(e.Str, fn)
	case *ast.SubstringExpression:
		e.Str = walkExpr(e.Str, fn)
		e.Start = walkExpr(e.Start, fn)
		e.Length = walkExpr(e.Length, fn)
	case *ast.ArrayConstructorExpression:
		for i := range e.Elements {
			e.Elements[i] = walkExpr(e.Elements[i], fn)
		}
		if e.Subquery != nil {
			walkStmtExprs(e.Subquery, fn)
		}
	case *ast.ArraySubscriptExpression:
		e.Array = walkExpr(e.Array, fn)
		for i := range e.Indices {
			e.Indices[i] = walkExpr(e.Indices[i], fn)
		}
	case *ast.ArraySliceExpression:
		e.Array = walkExpr(e.Array, fn)
		e.Start = walkExpr(e.Start, fn)
		e.End = walkExpr(e.End, fn)
		e.Step = walkExpr(e.Step, fn)
	case *ast.ListComprehension:
		e.Element = walkExpr(e.Element, fn)
		e.List = walkExpr(e.List, fn)
		e.If = walkExpr(e.If, fn)
		// Leaf nodes: *ast.Identifier, *ast.LiteralValue, *ast.IntervalExpression - no children
	}
	return expr
}

// walkStmtExprs walks all expressions inside a statement (if it's a SelectStatement).
func walkStmtExprs(stmt ast.Statement, fn func(ast.Expression) ast.Expression) {
	sel, ok := stmt.(*ast.SelectStatement)
	if !ok || sel == nil {
		return
	}
	for i := range sel.Columns {
		sel.Columns[i] = walkExpr(sel.Columns[i], fn)
	}
	sel.Where = walkExpr(sel.Where, fn)
	for i := range sel.OrderBy {
		sel.OrderBy[i].Expression = walkExpr(sel.OrderBy[i].Expression, fn)
	}
	for i := range sel.Joins {
		sel.Joins[i].Condition = walkExpr(sel.Joins[i].Condition, fn)
	}
}

// replaceTableInStmt recursively replaces table names in all parts of a statement,
// including FROM, JOINs, and all expressions (with subquery recursion).
func replaceTableInStmt(stmt ast.Statement, old, new string) {
	sel, ok := stmt.(*ast.SelectStatement)
	if !ok || sel == nil {
		return
	}
	replaceTableInFrom(sel.From, old, new)
	replaceTableInJoins(sel.Joins, old, new)
	for i := range sel.Columns {
		sel.Columns[i] = replaceTableInExpr(sel.Columns[i], old, new)
	}
	sel.Where = replaceTableInExpr(sel.Where, old, new)
	for i := range sel.OrderBy {
		sel.OrderBy[i].Expression = replaceTableInExpr(sel.OrderBy[i].Expression, old, new)
	}
}

func replaceTableInExpr(expr ast.Expression, old, new string) ast.Expression {
	if expr == nil {
		return nil
	}
	// For subquery-containing expressions, recurse into the full statement
	// so that FROM/JOIN table names are also replaced.
	switch e := expr.(type) {
	case *ast.ParenthesizedExpression:
		// Grouping parentheses are transparent: recurse so a wrapped subquery
		// still gets its FROM/JOIN tables replaced.
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		return e
	case *ast.FieldAccessExpression:
		// Recurse into the composite base so nested subqueries are renamed.
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		return e
	case *ast.SubqueryExpression:
		replaceTableInStmt(e.Subquery, old, new)
		return e
	case *ast.ExistsExpression:
		replaceTableInStmt(e.Subquery, old, new)
		return e
	case *ast.InExpression:
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		for i := range e.List {
			e.List[i] = replaceTableInExpr(e.List[i], old, new)
		}
		if e.Subquery != nil {
			replaceTableInStmt(e.Subquery, old, new)
		}
		return e
	case *ast.AnyExpression:
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		replaceTableInStmt(e.Subquery, old, new)
		return e
	case *ast.AllExpression:
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		replaceTableInStmt(e.Subquery, old, new)
		return e
	case *ast.AnyAllExpression:
		// = SOME (SELECT ...) keeps its subquery in Array.
		e.Expr = replaceTableInExpr(e.Expr, old, new)
		e.Array = replaceTableInExpr(e.Array, old, new)
		for i := range e.List {
			e.List[i] = replaceTableInExpr(e.List[i], old, new)
		}
		return e
	}
	return walkExpr(expr, func(e ast.Expression) ast.Expression {
		if id, ok := e.(*ast.Identifier); ok {
			if strings.EqualFold(id.Table, old) {
				id.Table = new
				id.Quotes = replacedQualifierQuote(id.Quotes)
			}
		}
		return e
	})
}

func qualifyExpr(expr ast.Expression, table string) ast.Expression {
	return walkExpr(expr, func(e ast.Expression) ast.Expression {
		if id, ok := e.(*ast.Identifier); ok {
			if id.Table == "" && id.Name != "*" {
				id.Table = table
			}
		}
		return e
	})
}
