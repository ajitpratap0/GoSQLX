// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// This file refuses the statements whose text both dialects accept but whose
// rows differ: an UPDATE or DELETE that names its target again in FROM across
// SQL Server, SET lists that read an earlier assignment across MySQL, and the
// outer-join anti-join to ClickHouse.

// checkRowMeaning adds to refused what it finds in every statement below stmt,
// statement i, CTE bodies included. The generic target names no engine and
// keeps the statement as written.
func checkRowMeaning(stmt ast.Statement, from, to keywords.SQLDialect, i int, refused *refusals) {
	if to == keywords.DialectGeneric {
		return
	}
	check := func(err error) {
		if err != nil {
			refused.add(i, err)
		}
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.UpdateStatement:
			if from != dSQLServer || !directWrite(stmt, s, to) {
				check(checkRepeatedTarget(s, from, to))
			}
			splitUpdateRows(s, from, to, i, refused)
			check(checkSetOrder(s, from, to))
		case *ast.UpdateExpression:
			// Check the source before adaptUpdateFrom qualifies MySQL SET
			// columns. Those generated qualifiers are not PostgreSQL fields.
			if from == dPostgres && s != nil {
				if name := postgresAssignmentForm(s.Column); name != "" {
					check(&UnsupportedConstructError{Construct: name, Target: to})
				}
			}
		case *ast.DeleteStatement:
			if from == dSQLServer && !directWrite(stmt, s, to) {
				check(checkDeleteFrom(s, from, to))
			}
		case *ast.SelectStatement:
			check(checkAntiJoin(s, from, to))
		}
		return true
	})
}

// checkRepeatedTarget refuses UPDATE t ... FROM t o when exactly one side is
// SQL Server. There a single reference to the target in FROM is the row being
// updated; every other engine joins it as a second copy of the table, so the
// statement updates every row (PostgreSQL, SQLite, Snowflake and Redshift
// document it as a self-join).
func checkRepeatedTarget(s *ast.UpdateStatement, from, to keywords.SQLDialect) error {
	// MySQL's UPDATE t JOIN u has no FROM; its first table is the target.
	if (from == dSQLServer) == (to == dSQLServer) || len(s.From) == 0 {
		return nil
	}
	refs := make([]*ast.TableReference, 0, len(s.From))
	for i := range s.From {
		refs = append(refs, &s.From[i])
	}
	if s.Extras != nil {
		for i := range s.Extras.Joins {
			refs = append(refs, &s.Extras.Joins[i].Left, &s.Extras.Joins[i].Right)
		}
	}
	for _, r := range refs {
		if !namesTarget(r, s.TableName, s.Alias) {
			continue
		}
		return &UnsupportedConstructError{
			Construct: "UPDATE with its target " + s.TableName + " named again in FROM", Pos: s.Pos, Target: to,
			Hint: "SQL Server reads it as the row being updated, other engines as a second copy of the table; " +
				"name the target once and join the other tables to it in WHERE, or filter with WHERE EXISTS (SELECT ...)",
		}
	}
	return nil
}

// namesTarget reports whether the FROM entry r names the statement's target.
func namesTarget(r *ast.TableReference, table, alias string) bool {
	if r.Alias != "" && (strings.EqualFold(r.Alias, table) || alias != "" && strings.EqualFold(r.Alias, alias)) {
		return true
	}
	return r.Subquery == nil && r.TableFunc == nil && r.Name != "" && sameTable(r.Name, table)
}

// sameTable compares two table names; an unqualified name may be any schema's.
func sameTable(a, b string) bool {
	as, at := splitTable(a)
	bs, bt := splitTable(b)
	return strings.EqualFold(at, bt) && (as == "" || bs == "" || strings.EqualFold(as, bs))
}

func splitTable(name string) (qualifier, table string) {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

// checkDeleteFrom refuses SQL Server's DELETE t FROM ... for targets other
// than MySQL and MariaDB, which read the second FROM list the same way.
func checkDeleteFrom(s *ast.DeleteStatement, from, to keywords.SQLDialect) error {
	if from != dSQLServer || to == dSQLServer || mysqlFamily(to) || len(s.From) == 0 {
		return nil
	}
	return &UnsupportedConstructError{
		Construct: "SQL Server DELETE ... FROM with a second table list", Pos: s.Pos, Target: to,
		Hint: "use DELETE FROM t WHERE EXISTS (SELECT ...)",
	}
}

// checkSetOrder refuses an UPDATE whose later value reads a column assigned
// earlier, between the MySQL family and every other dialect. MySQL and MariaDB
// assign a single-table UPDATE from left to right, so the later value sees the
// new one; the others evaluate every value from the old row.
//
//	https://dev.mysql.com/doc/refman/8.4/en/update.html
//	https://mariadb.com/kb/en/update/
func checkSetOrder(s *ast.UpdateStatement, from, to keywords.SQLDialect) error {
	if mysqlFamily(from) == mysqlFamily(to) || len(s.Assignments) < 2 {
		return nil
	}
	_, table := splitTable(s.TableName)
	var assigned []string
	for i := range s.Assignments {
		a := &s.Assignments[i]
		var found *ast.Identifier
		if len(assigned) > 0 && a.Value != nil {
			ast.Inspect(a.Value, func(n ast.Node) bool {
				id, ok := n.(*ast.Identifier)
				if !ok || id == nil || found != nil {
					return found == nil
				}
				if _, q := splitTable(id.Table); q != "" && !strings.EqualFold(q, table) && !strings.EqualFold(q, s.Alias) {
					return true
				}
				for _, c := range assigned {
					if strings.EqualFold(c, id.Name) {
						found = id
					}
				}
				return true
			})
		}
		if found != nil {
			pos := found.Pos
			if pos == (models.Location{}) {
				pos = s.Pos
			}
			return &UnsupportedConstructError{
				Construct: "UPDATE SET that reads " + found.Name + " after assigning it", Pos: pos, Target: to,
				Hint: "MySQL and MariaDB assign from left to right, so the value is the new one there and the old one elsewhere; " +
					"order the assignments so that no value reads an earlier column, compute the values in a joined subquery, " +
					"or write table.column for a column of another table",
			}
		}
		ast.Inspect(a.Column, func(n ast.Node) bool {
			if id, ok := n.(*ast.Identifier); ok && id != nil {
				assigned = append(assigned, id.Name)
			}
			return true
		})
	}
	return nil
}

// checkAntiJoin refuses LEFT JOIN r ... WHERE r.col IS NULL to ClickHouse,
// which fills an unmatched row with the column type's default (0, ”) unless
// join_use_nulls = 1, so the test keeps no row for a column that is not
// Nullable.
//
//	https://clickhouse.com/docs/sql-reference/statements/select/join
func checkAntiJoin(s *ast.SelectStatement, from, to keywords.SQLDialect) error {
	if to != dClickHouse || from == dClickHouse || s.Where == nil {
		return nil
	}
	var right []string
	for i := range s.Joins {
		if j := &s.Joins[i]; strings.EqualFold(j.Type, "LEFT") && j.Strictness == "" {
			name := j.Right.Alias
			if name == "" {
				name = j.Right.Name
			}
			right = append(right, name)
		}
	}
	if len(right) == 0 {
		return nil
	}
	// Only the top-level AND terms of WHERE are the clear anti-join.
	stack := []ast.Expression{s.Where}
	for len(stack) > 0 {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if p, ok := e.(*ast.ParenthesizedExpression); ok && p != nil {
			stack = append(stack, p.Expr)
			continue
		}
		b, ok := e.(*ast.BinaryExpression)
		if !ok || b == nil {
			continue
		}
		if strings.EqualFold(b.Operator, "AND") {
			stack = append(stack, b.Left, b.Right)
			continue
		}
		id, ok := b.Left.(*ast.Identifier)
		if !strings.EqualFold(b.Operator, "IS NULL") || b.Not || !ok || id == nil || id.Table == "" {
			continue
		}
		for _, r := range right {
			if strings.EqualFold(id.Table, r) {
				return &UnsupportedConstructError{
					Construct: "LEFT JOIN ... WHERE " + id.Table + "." + id.Name + " IS NULL", Pos: s.Pos, Target: to,
					Hint: "ClickHouse fills unmatched rows with type defaults, not NULL, unless join_use_nulls = 1; " +
						"write the query with SETTINGS join_use_nulls = 1",
				}
			}
		}
	}
	return nil
}
