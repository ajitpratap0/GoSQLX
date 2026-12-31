// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// numberCall returns the type of the numeric and date part functions whose
// result type the source dialect documents.
// https://www.postgresql.org/docs/current/functions-math.html
// https://dev.mysql.com/doc/refman/8.4/en/mathematical-functions.html
// https://mariadb.com/docs/server/reference/sql-functions/numeric-functions
// https://learn.microsoft.com/en-us/sql/t-sql/functions/mathematical-functions-transact-sql
// https://www.sqlite.org/lang_mathfunc.html
// https://clickhouse.com/docs/sql-reference/functions/arithmetic-functions
func (s *columnScope) numberCall(name string, args []ast.Expression) columnKind {
	if len(args) == 0 {
		if (name == "RANK" || name == "DENSE_RANK") && s.from != dOracle {
			return bigintKind
		}
		return unknownKind
	}
	k := s.kind(args[0])
	mysql := mysqlFamily(s.from)
	switch name {
	case "ABS":
		if len(args) == 1 && k.number() {
			return k
		}
	case "SIGN":
		switch {
		case len(args) != 1 || !k.number():
		case mysql, s.from == dSQLite, s.from == dClickHouse:
			return wholeKind
		case s.from == dSQLServer:
			return k
		case s.from == dPostgres && k.whole():
			return floatKind // sign(double precision) is the closest match.
		}
	case "MOD":
		if len(args) == 2 && s.from != dSQLite && s.from != dSQLServer {
			return s.binary("%", k, s.kind(args[1]))
		}
	case "FLOOR", "CEIL", "CEILING":
		if mysql && len(args) == 1 && k.number() && k != floatKind {
			return wholeKind
		}
	case "ROUND", "TRUNCATE":
		if mysql && k.whole() {
			return k
		}
	case "CHAR_LENGTH", "CHARACTER_LENGTH":
		if mysql || s.from == dPostgres {
			return wholeKind
		}
	case "LEN", "DATEPART":
		if s.from == dSQLServer {
			return wholeKind
		}
	case "DATEDIFF":
		if mysql || s.from == dSQLServer {
			return wholeKind
		}
	case "YEAR", "MONTH", "DAY":
		if mysql || s.from == dSQLServer || s.from == dSnowflake {
			return wholeKind
		}
	case "QUARTER", "WEEK", "DAYOFMONTH", "DAYOFWEEK", "DAYOFYEAR", "HOUR", "MINUTE", "SECOND":
		if mysql || s.from == dSnowflake {
			return wholeKind
		}
	}
	return unknownKind
}

// extractKind returns the type of EXTRACT(field FROM x). PostgreSQL returns a
// numeric, also for the fields that hold a whole number.
// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_extract
// https://cloud.google.com/bigquery/docs/reference/standard-sql/date_functions#extract
// https://docs.aws.amazon.com/redshift/latest/dg/r_EXTRACT_function.html
func (s *columnScope) extractKind(field string) columnKind {
	switch strings.ToUpper(field) {
	case "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE":
	default:
		return unknownKind
	}
	switch s.from {
	case dPostgres:
		return decimalSumKind
	case dMySQL, dMariaDB, dBigQuery, dRedshift, dOracle, dSnowflake, dClickHouse:
		return wholeKind
	}
	return unknownKind
}
