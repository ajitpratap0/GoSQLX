// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// SQL Server exposes the new row through INSERTED and the deleted row
// through DELETED. OUTPUT INTO also writes another table.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/output-clause-transact-sql
// https://www.postgresql.org/docs/current/dml-returning.html
// https://www.sqlite.org/lang_returning.html
// https://mariadb.com/kb/en/insertreturning/
// https://mariadb.com/kb/en/delete/
func (d *change) results() {
	x := d.x
	if x.OutputInto != nil {
		d.refuse("SQL Server OUTPUT ... INTO", "write the output rows to the destination separately")
		x.OutputInto = nil
	}
	if len(x.ReturningInto) > 0 {
		return
	}
	row := "INSERTED"
	if d.verb == "DELETE" {
		row = "DELETED"
	}
	if len(d.returning) > 0 {
		if d.to != dSQLServer {
			if d.to == dSQLite && d.hasOthers {
				resultColumns(d.returning, func(id *ast.Identifier) {
					if id.Table == "" {
						return
					}
					if !matchesDMLTable(&d.target, id.Table) {
						d.refuse("RETURNING "+id.Table+"."+id.Name, "return only columns of the target table")
						return
					}
					d.returnedColumn(id)
				})
			}
			// MariaDB allows RETURNING only on a single-table DELETE.
			// https://mariadb.com/kb/en/delete/
			if d.to == dMariaDB && d.verb == "DELETE" && d.hasOthers {
				d.refuse("DELETE ... USING with RETURNING", "read the affected rows in a separate statement")
			}
			if !hzReturning.allows(d.to) {
				d.refuse("RETURNING", "read the affected rows in a separate statement")
				d.returning = nil
			}
			return
		}
		if d.from != dPostgres && d.from != dSQLite && d.from != dMariaDB {
			return
		}
		resultColumns(d.returning, func(id *ast.Identifier) {
			switch {
			case id.Table != "" && !matchesDMLTable(&d.target, id.Table):
				return
			case id.Table == "" && id.Name != "*" && d.hasOthers:
				d.refuse("RETURNING unqualified column "+id.Name, "qualify the column with the target or source table")
			default:
				dmlQualifier(id, row, 0)
			}
		})
		x.Output, d.returning = d.returning, nil
		return
	}
	if len(x.Output) == 0 || d.from != dSQLServer {
		return
	}
	switch d.to {
	case dPostgres, dSQLite:
	case dMariaDB:
		if d.verb == "UPDATE" || len(d.others) > 0 {
			d.refuse(d.verb+" OUTPUT", "read the affected rows in a separate statement")
			x.Output = nil
			return
		}
	default:
		d.refuse(hzOutput.name, hzOutput.hint)
		x.Output = nil
		return
	}
	resultColumns(x.Output, func(id *ast.Identifier) {
		switch {
		case strings.EqualFold(id.Table, row):
			d.returnedColumn(id)
		case strings.EqualFold(id.Table, "DELETED") || strings.EqualFold(id.Table, "INSERTED"):
			// PostgreSQL added OLD and NEW to RETURNING in version 18.
			// https://www.postgresql.org/docs/18/dml-returning.html
			d.refuse(d.verb+" OUTPUT "+id.Table+"."+id.Name, "return only columns of "+row)
		case id.Table == "" && id.Name != "*" && d.hasOthers:
			d.refuse("OUTPUT unqualified column "+id.Name, "qualify the column with "+row+" or its source table")
		case id.Table != "" && d.to != dPostgres:
			d.refuse("OUTPUT "+id.Table+"."+id.Name, "return only columns of "+row)
		}
	})
	d.returning, x.Output = x.Output, nil
}

func (d *change) returnedColumn(id *ast.Identifier) {
	name, q := "", ast.NameQuote(0)
	if len(d.others) > 0 {
		name, q = dmlName(&d.target)
		// SQLite RETURNING cannot see an UPDATE FROM auxiliary table or
		// resolve the target alias. It accepts the target's own columns.
		// https://www.sqlite.org/lang_returning.html#limitations_and_caveats
		if d.to == dSQLite {
			base := d.target
			base.Alias = ""
			name, q = dmlName(&base)
			if id.Name == "*" {
				name, q = "", 0
			}
		}
	}
	dmlQualifier(id, name, q)
}

// Each subquery has its own column bindings.
func resultColumns(list []ast.Expression, visit func(*ast.Identifier)) {
	for _, e := range list {
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectStatement, *ast.SetOperation:
				return false
			case *ast.Identifier:
				if x.Table != "" || !sessionName(x) {
					visit(x)
				}
			}
			return true
		})
	}
}
