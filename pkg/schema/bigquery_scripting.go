// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// lineageQuery unwraps GoogleSQL scripts with exactly one query. A CTE,
// derived table or scalar subquery inside that query belongs to its scope.
// Do not merge independent result sets or silently pick one branch.
func lineageQuery(stmt ast.Statement) ast.Statement {
	switch s := stmt.(type) {
	case *ast.ProcedureStatement:
		if s == nil || !s.BigQuery {
			return stmt
		}
	case *ast.CreateRoutineStatement:
		if s == nil || s.BigQuery == nil {
			return stmt
		}
	case *ast.DeclareStatement:
		if s == nil || !s.BigQuery {
			return stmt
		}
	default:
		return stmt
	}
	var result ast.Statement
	budget, depth := columnLineageBudget, 0
	ambiguous := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if n == nil {
			depth--
			return false
		}
		if ambiguous {
			return false
		}
		budget--
		if budget < 0 || depth >= columnLineageDepth {
			ambiguous = true
			return false
		}
		switch q := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation, *ast.PipeQuery, *ast.Values:
			if result != nil {
				ambiguous = true
			}
			result = q.(ast.Statement)
			return false
		}
		depth++
		return true
	})
	if ambiguous {
		return nil
	}
	return result
}
