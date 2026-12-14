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

package rules

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// String aggregates write their ordering and separator differently (#1050):
//
//	PostgreSQL, BigQuery, SQLite 3.44+   STRING_AGG(x, s ORDER BY k)
//	SQL Server                           STRING_AGG(x, s) WITHIN GROUP (ORDER BY k)
//	MySQL, MariaDB                       GROUP_CONCAT(x ORDER BY k SEPARATOR 's')
//	SQLite                               group_concat(x, s ORDER BY k)
//
// stringAggStep moves the ordering and the separator into the target's form
// for the calls transpile already carries to that target. It runs after the
// NULL-ordering pass, so the NULLS clauses and CASE keys that pass added move
// with the ORDER BY. A form the target cannot write is refused. Each output
// was compared on PostgreSQL 17, SQL Server (Azure SQL Edge), MySQL 8.4,
// MariaDB 11.8 and SQLite 3.54 over rows with NULL keys and NULL values.
func stringAggStep(from, to keywords.SQLDialect) (step, bool) {
	var fn exprRewriter
	switch {
	case to == keywords.DialectSQLServer:
		fn = stringAggToWithinGroup
	case to == keywords.DialectPostgreSQL || to == keywords.DialectBigQuery || to == keywords.DialectSQLite:
		fn = stringAggToArgumentOrder
	default:
		fn = nil
	}
	mysqlFrom := from == keywords.DialectMySQL || from == keywords.DialectMariaDB
	mysqlTo := to == keywords.DialectMySQL || to == keywords.DialectMariaDB
	switch {
	case mysqlFrom && to == keywords.DialectSQLite:
		fn = chain(fn, groupConcatToSQLite)
	case from == keywords.DialectSQLite && mysqlTo:
		fn = groupConcatToMySQL
	}
	if fn == nil || from == to {
		return step{}, false
	}
	return exprStep(isStringAggregate, fn), true
}

// chain applies a, then b to a's result. Both are rewriters of this file,
// which return their input unchanged when they do not apply.
func chain(a, b exprRewriter) exprRewriter {
	return func(e ast.Expression) (ast.Expression, error) {
		r, err := a(e)
		if err != nil {
			return nil, err
		}
		return b(r)
	}
}

func isStringAggregate(n ast.Node) bool {
	f, ok := n.(*ast.FunctionCall)
	return ok && f != nil && (strings.EqualFold(f.Name, "STRING_AGG") || strings.EqualFold(f.Name, "GROUP_CONCAT"))
}

// aggregateCall returns the call when it is a plain (non-window) call of name.
func aggregateCall(e ast.Expression, name string) *ast.FunctionCall {
	f, ok := e.(*ast.FunctionCall)
	if !ok || f == nil || f.Over != nil || !strings.EqualFold(f.Name, name) {
		return nil
	}
	return f
}

// stringAggToWithinGroup writes STRING_AGG(x, s ORDER BY k) as SQL Server's
// STRING_AGG(x, s) WITHIN GROUP (ORDER BY k). SQL Server has no DISTINCT form
// (Msg 102), so STRING_AGG(DISTINCT ...) is refused.
func stringAggToWithinGroup(e ast.Expression) (ast.Expression, error) {
	f := aggregateCall(e, "STRING_AGG")
	if f == nil {
		return e, nil
	}
	if f.Distinct {
		return nil, fmt.Errorf("STRING_AGG(DISTINCT ...) cannot be transpiled to sqlserver: its STRING_AGG has no DISTINCT; aggregate a SELECT DISTINCT subquery instead")
	}
	if len(f.OrderBy) > 0 && len(f.WithinGroup) == 0 {
		f.WithinGroup, f.OrderBy = f.OrderBy, nil
	}
	return e, nil
}

// stringAggToArgumentOrder writes SQL Server's STRING_AGG(x, s) WITHIN GROUP
// (ORDER BY k) as STRING_AGG(x, s ORDER BY k), the form of PostgreSQL,
// BigQuery and SQLite, which reject WITHIN GROUP on STRING_AGG.
func stringAggToArgumentOrder(e ast.Expression) (ast.Expression, error) {
	f := aggregateCall(e, "STRING_AGG")
	if f == nil {
		return e, nil
	}
	if len(f.WithinGroup) > 0 && len(f.OrderBy) == 0 {
		f.OrderBy, f.WithinGroup = f.WithinGroup, nil
	}
	return e, nil
}

// groupConcatToSQLite writes MySQL's GROUP_CONCAT(x ORDER BY k SEPARATOR 's')
// as SQLite's GROUP_CONCAT(x, 's' ORDER BY k); SQLite has no SEPARATOR word.
// Both default to ','. MySQL concatenates several expressions per row, while
// SQLite reads a second argument as the separator, and SQLite allows DISTINCT
// with one argument only, so those forms are refused.
func groupConcatToSQLite(e ast.Expression) (ast.Expression, error) {
	f := aggregateCall(e, "GROUP_CONCAT")
	if f == nil {
		return e, nil
	}
	if len(f.Arguments) != 1 {
		return nil, fmt.Errorf("GROUP_CONCAT() of several expressions cannot be transpiled to sqlite: sqlite reads the second argument as the separator; concatenate them with || first")
	}
	x := f.DialectExtras()
	sep := x.Separator
	if sep == nil {
		return e, nil
	}
	s, ok := sep.Value.(string)
	if f.Distinct {
		if !ok || s != "," {
			return nil, fmt.Errorf("GROUP_CONCAT(DISTINCT ... SEPARATOR) cannot be transpiled to sqlite: sqlite allows DISTINCT only with the default ',' separator")
		}
	} else {
		f.Arguments = append(f.Arguments, sep)
	}
	f.EnsureExtras().Separator = nil
	return e, nil
}

// groupConcatToMySQL writes SQLite's group_concat(x, 's' ORDER BY k) as
// MySQL's group_concat(x ORDER BY k SEPARATOR 's'). Written unchanged it
// concatenates x and 's' on each row and joins the rows with ','. MySQL's
// SEPARATOR takes a string literal only.
func groupConcatToMySQL(e ast.Expression) (ast.Expression, error) {
	f := aggregateCall(e, "GROUP_CONCAT")
	if f == nil || len(f.Arguments) != 2 {
		return e, nil
	}
	sep, ok := f.Arguments[1].(*ast.LiteralValue)
	if !ok || sep == nil || !strings.EqualFold(sep.Type, "string") {
		return nil, fmt.Errorf("group_concat() with a separator that is not a string literal cannot be transpiled to mysql or mariadb: their SEPARATOR takes a string literal")
	}
	f.Arguments = f.Arguments[:1]
	f.EnsureExtras().Separator = sep
	return e, nil
}
