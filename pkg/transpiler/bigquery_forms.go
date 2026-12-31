// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Two forms that BigQuery spells like Snowflake or Oracle and reads another
// way, in either direction. BigQuery has no support table, so the re-parse of
// the output would accept them.
const (
	matchRecognizeName = "MATCH_RECOGNIZE"
	setByNameName      = "set operation that matches columns by name"
)

// matchRecognizeRefusal refuses MATCH_RECOGNIZE between BigQuery and another
// dialect: BigQuery takes only aggregates in MEASURES, has no ALL ROWS PER
// MATCH and has its own OPTIONS.
func matchRecognizeRefusal(pos models.Location, to keywords.SQLDialect) *UnsupportedConstructError {
	return &UnsupportedConstructError{Construct: matchRecognizeName, Pos: pos, Target: to,
		Hint: "BigQuery takes other MEASURES and options than Oracle and Snowflake; rewrite the clause"}
}

// setByNameRefusal refuses UNION ALL BY NAME and its relatives between two
// dialects: Snowflake fills a column that one side lacks with NULL, BigQuery
// rejects it unless FULL is written.
func setByNameRefusal(pos models.Location, to keywords.SQLDialect) *UnsupportedConstructError {
	return &UnsupportedConstructError{Construct: setByNameName, Pos: pos, Target: to,
		Hint: "list the columns of both queries in the same order"}
}

// bigQueryFormsNeeded reports whether checkBigQueryForms may find something in
// sql for the target to.
func bigQueryFormsNeeded(sql string, from, to keywords.SQLDialect, setOps bool) bool {
	return to == dBigQuery && from != to &&
		(containsFold(sql, "recognize") || setOps && containsFold(sql, "name"))
}

// checkBigQueryForms refuses the two forms above for a BigQuery target.
func checkBigQueryForms(stmt ast.Statement, to keywords.SQLDialect) error {
	var found []*UnsupportedConstructError
	var pos models.Location
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement:
			pos = x.Pos
		case *ast.SetOperation:
			if x.ColumnMatch != nil {
				found = append(found, setByNameRefusal(x.Pos, to))
			}
		case *ast.MatchRecognizeClause:
			found = append(found, matchRecognizeRefusal(pos, to))
		}
		return true
	})
	return allFound(found)
}
