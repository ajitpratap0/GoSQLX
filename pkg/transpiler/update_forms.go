// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Split rows before checkSetOrder so it sees dependencies within a row
// as well as those between rows. A subquery cannot be split this way.
// https://www.postgresql.org/docs/current/sql-update.html
// https://www.sqlite.org/lang_update.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/UPDATE.html
// https://docs.snowflake.com/en/sql-reference/sql/update
// https://dev.mysql.com/doc/refman/8.4/en/update.html
// https://mariadb.com/kb/en/update/
// https://learn.microsoft.com/en-us/sql/t-sql/queries/update-transact-sql
// https://clickhouse.com/docs/sql-reference/statements/update
// https://cloud.google.com/bigquery/docs/reference/standard-sql/dml-syntax#update_statement
// https://docs.aws.amazon.com/redshift/latest/dg/r_UPDATE.html
func splitUpdateRows(s *ast.UpdateStatement, from, to keywords.SQLDialect, index int, refused *refusals) {
	switch from {
	case dPostgres, dSQLite, dOracle, dSnowflake:
	default:
		return
	}
	switch to {
	case dMySQL, dMariaDB, dSQLServer, dClickHouse, dBigQuery, dRedshift:
	default:
		return
	}
	var sets []ast.UpdateExpression
	for i, set := range s.Assignments {
		cols, ok := set.Column.(*ast.TupleExpression)
		if !ok {
			if sets != nil {
				sets = append(sets, set)
			}
			continue
		}
		if sets == nil {
			sets = make([]ast.UpdateExpression, i, len(s.Assignments)+len(cols.Expressions))
			copy(sets, s.Assignments[:i])
		}
		vals, ok := set.Value.(*ast.TupleExpression)
		if !ok || len(cols.Expressions) != len(vals.Expressions) {
			refused.add(index, &UnsupportedConstructError{Construct: "UPDATE ... SET (a, b) = ...", Pos: s.Pos, Target: to, Hint: "supply a separate expression for each assigned column"})
			continue
		}
		for j, col := range cols.Expressions {
			sets = append(sets, ast.UpdateExpression{Column: col, Value: vals.Expressions[j]})
		}
	}
	if sets != nil {
		s.Assignments = sets
	}
}
