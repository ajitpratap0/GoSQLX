// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Oracle ROWNUM numbers the rows a query block produces as they pass its
// WHERE clause, before GROUP BY, aggregation, window functions, DISTINCT and
// ORDER BY. A filter ROWNUM <= n (or ROWNUM < n+1) in the WHERE clause of a
// query block that has none of those keeps the first n rows the block
// produces, in no defined order: exactly what a row limit (LIMIT n, FETCH
// FIRST n ROWS ONLY, TOP n) does. rownumToFetch rewrites that one form into
// the statement's FETCH clause, which the row-limit rule and the formatter
// write in the target's spelling. Every other use of ROWNUM stays and is
// refused by the hazard check (hzRownum).
//
// The form is checked on live Oracle 23ai, PostgreSQL 17, MySQL 8.4,
// MariaDB 11, SQL Server (Azure SQL Edge) and SQLite: the source and the
// translation return the same number of rows, all satisfying the other
// predicates (#1047).

// rownumToFetch rewrites a top-level conjunct ROWNUM <= n or ROWNUM < n of
// the WHERE clause of an Oracle root SELECT into FETCH FIRST n ROWS ONLY,
// when the translation is exact. It reports whether it changed the tree.
func rownumToFetch(stmt ast.Statement) bool {
	s, ok := stmt.(*ast.SelectStatement)
	if !ok || s == nil || s.Where == nil || !rownumLimitable(s) {
		return false
	}
	conjuncts := splitAnd(s.Where, nil)
	at, n := -1, int64(0)
	for i, c := range conjuncts {
		if v, ok := rownumBound(c); ok {
			if at >= 0 {
				return false // two ROWNUM bounds: leave them to the refusal
			}
			at, n = i, v
		}
	}
	if at < 0 || n < 1 {
		return false
	}
	conjuncts = append(conjuncts[:at], conjuncts[at+1:]...)
	s.Where = joinAnd(conjuncts)
	s.Fetch = &ast.FetchClause{FetchValue: &n, FetchType: "FIRST"}
	return true
}

// rownumLimitable reports whether a row limit on s means what a ROWNUM
// filter in its WHERE clause means: nothing in s runs between the WHERE
// clause and the end of the query block except the select list, and the
// select list neither aggregates nor computes window functions.
func rownumLimitable(s *ast.SelectStatement) bool {
	if s.Distinct || len(s.DistinctOnColumns) > 0 || s.Top != nil || len(s.GroupBy) > 0 ||
		s.Having != nil || s.Qualify != nil || s.StartWith != nil || s.ConnectBy != nil ||
		len(s.Windows) > 0 || len(s.OrderBy) > 0 || s.Limit != nil || s.Offset != nil ||
		s.Fetch != nil || s.For != nil || len(s.Settings) > 0 || s.PrewhereClause != nil ||
		s.Sample != nil || s.ArrayJoin != nil {
		return false
	}
	if s.Extras != nil && !reflect.ValueOf(*s.Extras).IsZero() {
		return false
	}
	// A derived table or CTE with ORDER BY is the top-N idiom: Oracle
	// numbers its rows in that order, but other engines may ignore the
	// order of a derived table or CTE (MariaDB) or reject it (SQL Server).
	var ctes []*ast.CommonTableExpr
	if s.With != nil {
		ctes = s.With.CTEs
	}
	for i := range s.From {
		if orderedSource(&s.From[i], ctes) {
			return false
		}
	}
	for i := range s.Joins {
		if orderedSource(&s.Joins[i].Right, ctes) {
			return false
		}
	}
	for _, c := range s.Columns {
		if !scalarOnly(c) {
			return false
		}
	}
	return true
}

// orderedSource reports whether a row source of the root query block has an
// ORDER BY of its own: a derived table with an ORDER BY in any set-operation
// branch, nested query or WITH clause, or a reference to one of ctes (the
// root's WITH clause) whose query has one, directly or through the derived
// tables and other CTEs it reads. The check is conservative: an ORDER BY
// anywhere in such a query counts, and a CTE name is matched ignoring case.
func orderedSource(r *ast.TableReference, ctes []*ast.CommonTableExpr) bool {
	o := orderScan{ctes: ctes, seen: make(map[*ast.CommonTableExpr]bool)}
	return o.ref(r)
}

// orderScan finds an ORDER BY reachable from a row source. seen guards
// against recursive and mutually referencing CTEs.
type orderScan struct {
	ctes []*ast.CommonTableExpr
	seen map[*ast.CommonTableExpr]bool
}

func (o *orderScan) ref(r *ast.TableReference) bool {
	switch {
	case r == nil:
		return false
	case r.Subquery != nil:
		return o.query(r.Subquery)
	case r.SetSubquery != nil:
		return o.query(r.SetSubquery)
	case r.Name != "" && r.TableFunc == nil:
		return o.cte(r.Name)
	}
	return false
}

// cte reports whether name is a CTE of the root WITH clause whose query is
// ordered.
func (o *orderScan) cte(name string) bool {
	for _, c := range o.ctes {
		if c == nil || c.Statement == nil || !strings.EqualFold(c.Name, name) {
			continue
		}
		if o.seen[c] {
			return false
		}
		o.seen[c] = true
		return o.query(c.Statement)
	}
	return false
}

// query reports whether q has an ORDER BY anywhere, or reads an ordered CTE.
func (o *orderScan) query(q ast.Node) bool {
	ordered := false
	ast.Inspect(q, func(n ast.Node) bool {
		if ordered {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectStatement:
			ordered = x != nil && len(x.OrderBy) > 0
		case *ast.SetOperation:
			ordered = x != nil && x.Tail != nil && len(x.Tail.OrderBy) > 0
		case *ast.TableReference:
			// Its subquery, if any, is visited as a child.
			ordered = x != nil && x.Subquery == nil && x.SetSubquery == nil &&
				x.Name != "" && x.TableFunc == nil && o.cte(x.Name)
		}
		return !ordered
	})
	return ordered
}

// scalarOnly reports whether a select-list expression computes a value per
// row: it calls only the Oracle built-in scalar functions below, with no
// OVER, FILTER or WITHIN GROUP. A subquery is its own query block and is not
// looked into. Any other call could be an aggregate (built-in or user
// defined), which a row limit applied after it would change.
func scalarOnly(e ast.Expression) bool {
	ok := true
	ast.Inspect(e, func(n ast.Node) bool {
		if !ok {
			return false
		}
		switch x := n.(type) {
		case *ast.SubqueryExpression, *ast.ExistsExpression, *ast.SelectStatement:
			return false
		case *ast.FunctionCall:
			if x.Over != nil || x.Filter != nil || len(x.WithinGroup) > 0 || x.Distinct ||
				len(x.OrderBy) > 0 || !oracleScalarFunctions[strings.ToUpper(x.Name)] {
				ok = false
			}
		}
		return ok
	})
	return ok
}

// oracleScalarFunctions lists Oracle built-in single-row functions. None of
// them is an aggregate in any form.
var oracleScalarFunctions = map[string]bool{
	"ABS": true, "CEIL": true, "COALESCE": true, "CONCAT": true, "DECODE": true,
	"FLOOR": true, "GREATEST": true, "INITCAP": true, "INSTR": true, "LEAST": true,
	"LENGTH": true, "LOWER": true, "LPAD": true, "LTRIM": true, "MOD": true,
	"NULLIF": true, "NVL": true, "NVL2": true, "POWER": true, "REPLACE": true,
	"ROUND": true, "RPAD": true, "RTRIM": true, "SIGN": true, "SQRT": true,
	"SUBSTR": true, "TO_CHAR": true, "TO_DATE": true, "TO_NUMBER": true,
	"TRIM": true, "TRUNC": true, "UPPER": true,
}

// rownumBound returns the row count a conjunct ROWNUM <= n or ROWNUM < n
// (or n >= ROWNUM, n > ROWNUM) keeps, for a decimal integer literal n.
func rownumBound(e ast.Expression) (int64, bool) {
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b == nil || b.Not || b.CustomOp != nil {
		return 0, false
	}
	op := b.Operator
	var lit ast.Expression
	switch {
	case isRownum(b.Left):
		lit = b.Right
	case isRownum(b.Right):
		lit = b.Left
		switch op {
		case ">=":
			op = "<="
		case ">":
			op = "<"
		default:
			return 0, false
		}
	default:
		return 0, false
	}
	n, ok := decimalInt(lit)
	if !ok {
		return 0, false
	}
	switch op {
	case "<=":
		return n, true
	case "<":
		return n - 1, true
	}
	return 0, false
}

// isRownum reports an unquoted, unqualified ROWNUM: the pseudo-column the
// Oracle parser marks, or the same name in a tree built by hand.
func isRownum(e ast.Expression) bool {
	id, ok := e.(*ast.Identifier)
	if !ok || id == nil {
		return false
	}
	if id.Pseudo == ast.PseudoColumnRownum {
		return true
	}
	return id.Table == "" && id.QuoteStyle == 0 && !id.Quoted && strings.EqualFold(id.Name, "ROWNUM")
}

// decimalInt returns the value of a decimal integer literal.
func decimalInt(e ast.Expression) (int64, bool) {
	l, ok := e.(*ast.LiteralValue)
	if !ok || l == nil || l.Type != "int" {
		return 0, false
	}
	s, ok := l.Value.(string)
	if !ok || s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// splitAnd appends the top-level AND conjuncts of e to out.
func splitAnd(e ast.Expression, out []ast.Expression) []ast.Expression {
	if b, ok := e.(*ast.BinaryExpression); ok && b != nil && !b.Not && strings.EqualFold(b.Operator, "AND") {
		out = splitAnd(b.Left, out)
		return splitAnd(b.Right, out)
	}
	return append(out, e)
}

// joinAnd rebuilds a left-deep AND of conjuncts; none gives nil.
func joinAnd(conjuncts []ast.Expression) ast.Expression {
	var out ast.Expression
	for _, c := range conjuncts {
		if out == nil {
			out = c
			continue
		}
		out = &ast.BinaryExpression{Left: out, Operator: "AND", Right: c}
	}
	return out
}
