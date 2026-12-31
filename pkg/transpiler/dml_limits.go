// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TOP chooses an unordered subset. PERCENT and WITH TIES cannot be
// expressed as a fixed count. MySQL limits the number of matching rows.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/top-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/update.html
// https://dev.mysql.com/doc/refman/8.4/en/delete.html
// https://mariadb.com/kb/en/limit/
func (d *change) limit() {
	x := d.x
	if x.Top == nil && x.Limit == nil && len(x.OrderBy) == 0 {
		return
	}
	if mysqlFamily(d.from) && mysqlFamily(d.to) {
		return
	}
	what := hzDMLOrder.name
	count := x.Limit
	if top := x.Top; top != nil {
		x.Top = nil
		what = d.verb + " TOP"
		if top.IsPercent || top.WithTies {
			suffix := " PERCENT"
			if top.WithTies {
				suffix = " WITH TIES"
			}
			d.refuse(what+suffix, "give an integer row count")
			return
		}
		if d.from != dSQLServer || count != nil {
			d.refuse(what, "give a single integer row count")
			return
		}
		count = top.Count
	}
	order := x.OrderBy
	x.Limit, x.OrderBy = nil, nil
	if d.hasOthers {
		d.refuse(what+" with a join", "select unique target keys before limiting the write")
		return
	}
	n, ok := decimalInt(count)
	if !ok {
		d.refuse(what, "give a nonnegative integer row count")
		return
	}
	switch d.to {
	case dMySQL, dMariaDB:
		x.Limit, x.OrderBy = count, order
	case dSQLServer:
		top := &ast.TopClause{Count: count, Parenthesized: true}
		if len(order) == 0 {
			x.Top = top
			return
		}
		d.orderedTop(top, order)
	case dPostgres, dSQLite, dOracle:
		// The row identifier selects the physical rows chosen by the ordered
		// query. A ctid is unique only within one physical table, so partitions
		// and child tables need their tableoid too. SQLite needs a rowid table. A
		// column named rowid hides the row identifier, one named _rowid_ is
		// far less likely.
		// https://www.postgresql.org/docs/current/sql-update.html
		// https://www.postgresql.org/docs/current/ddl-system-columns.html
		// https://www.sqlite.org/rowidtable.html
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ROWID-Pseudocolumn.html
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
		keys := []string{"tableoid", "ctid"}
		q := &ast.SelectStatement{From: []ast.TableReference{d.target}, Where: d.where, OrderBy: order}
		if d.to == dOracle {
			keys = []string{"ROWID"}
			q.Fetch = &ast.FetchClause{FetchType: "FIRST", FetchValue: &n}
		} else {
			if d.to == dSQLite {
				keys = []string{"_rowid_"}
			}
			size := int(n)
			q.Limit = &size
		}
		column := func(key string) ast.Expression {
			id := &ast.Identifier{Name: key}
			dmlQualifier(id, d.target.Alias, d.target.AliasQuote)
			// ROWID is already in Oracle spelling. Keep its name part bare
			// when quoteTargetWords checks source names reserved in Oracle.
			if d.to == dOracle {
				id.Quotes = id.Quotes.WithStyle('"')
			}
			return id
		}
		row := make([]ast.Expression, len(keys))
		for i, key := range keys {
			q.Columns = append(q.Columns, column(key))
			row[i] = column(key)
		}
		target := row[0]
		if len(row) > 1 {
			target = &ast.TupleExpression{Expressions: row}
		}
		d.where = &ast.InExpression{Expr: target, Subquery: q}
	default:
		d.refuse(what, "select the affected keys in a separate query")
	}
}

// SQL Server orders the SELECT in the updatable CTE, before TOP chooses
// its rows. Keep the original table alias inside that query.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/with-common-table-expression-transact-sql
// https://learn.microsoft.com/en-us/sql/t-sql/queries/update-transact-sql
func (d *change) orderedTop(top *ast.TopClause, order []ast.OrderByExpression) {
	if d.with == nil {
		d.with = &ast.WithClause{}
	}
	q := &ast.SelectStatement{
		Top: top, Columns: []ast.Expression{&ast.Identifier{Name: "*"}},
		From: []ast.TableReference{d.target}, Where: d.where, OrderBy: order,
	}
	// A CTE can shadow a real table even inside a WHERE subquery.
	used := make(map[string]bool)
	for _, c := range d.with.CTEs {
		used[strings.ToLower(c.Name)] = true
	}
	ast.Inspect(q, func(n ast.Node) bool {
		if r, ok := n.(*ast.TableReference); ok {
			_, base := splitTable(r.Name)
			used[strings.ToLower(base)] = true
			used[strings.ToLower(r.Alias)] = true
		}
		return true
	})
	name := "limited"
	for i := 2; used[name]; i++ {
		name = "limited" + strconv.Itoa(i)
	}
	d.with.CTEs = append(d.with.CTEs, &ast.CommonTableExpr{Name: name, Statement: q})
	for _, a := range d.sets {
		ast.Inspect(a.Value, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.SelectStatement:
				d.refuse("UPDATE ... ORDER BY ... LIMIT with a subquery in SET", "compute the value in a separate query")
				return false
			case *ast.Identifier:
				if matchesDMLTable(&d.target, v.Table) {
					dmlQualifier(v, name, 0)
				}
			}
			return true
		})
	}
	d.target = ast.TableReference{Name: name}
	d.where = nil
}
