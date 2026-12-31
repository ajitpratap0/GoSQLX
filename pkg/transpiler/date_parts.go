// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// SQLite returns padded text. SQL Server uses an unquoted field name.
// https://www.sqlite.org/lang_datefunc.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datepart-transact-sql
// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
func calendarField(unit string, x ast.Expression, to keywords.SQLDialect) ast.Expression {
	switch to {
	case dSQLite:
		var fmt string
		switch unit {
		case "YEAR":
			fmt = "%Y"
		case "MONTH":
			fmt = "%m"
		case "DAY":
			fmt = "%d"
		case "HOUR":
			fmt = "%H"
		case "MINUTE":
			fmt = "%M"
		case "SECOND":
			fmt = "%S"
		default:
			return nil
		}
		return castAs(call("strftime", stringLiteralOf(fmt), x), "INTEGER")
	case dSQLServer:
		return call("DATEPART", &ast.Identifier{Name: strings.ToLower(unit)}, x)
	case dOracle:
		// Oracle treats a DATE as having no time fields in EXTRACT.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/EXTRACT-datetime.html
		if unit == "HOUR" || unit == "MINUTE" || unit == "SECOND" {
			x = castAs(x, "TIMESTAMP")
		}
	}
	if unit == "SECOND" && (to == dPostgres || to == dOracle) {
		return call("FLOOR", extract(unit, x))
	}
	return extract(unit, x)
}
