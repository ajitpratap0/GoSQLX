// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// typedUtilityRefusal refuses the typed forms of formerly verbatim
// statements (#1047) for a target that cannot run them. No other dialect has
// Snowflake COPY INTO or tasks, or Oracle materialized view logs and
// ALTER ... COMPILE, so they never cross dialects. A trigger is procedural
// code of its dialect family and is refused as it was when it parsed to a
// verbatim CREATE TRIGGER statement. The check runs before any rewrite, so
// the refusal names the statement, not something inside it, or a bind
// parameter inside it. Like the verbatim procedural units
// (checkStatementUnit), it applies to every target but generic, which is
// written unchecked: Redshift and BigQuery have none of these statements.
func typedUtilityRefusal(stmt ast.Statement, from, to keywords.SQLDialect) error {
	if from == to || to == dGeneric {
		return nil
	}
	var construct, hint string
	var pos models.Location
	switch s := stmt.(type) {
	case *ast.SignalStatement, *ast.GetDiagnosticsStatement:
		if mysqlFamily(to) {
			return nil
		}
		construct = stmt.TokenLiteral()
	case *ast.ImportTableStatement, *ast.AlterInstanceStatement, *ast.CloneStatement:
		construct = stmt.TokenLiteral()
	case *ast.CopyIntoStatement:
		construct, hint, pos = "Snowflake COPY INTO", "load or unload files with the target's own bulk-load command", s.Pos
		if s.SQLServer != nil {
			construct = "SQL Server COPY INTO"
		}
	case *ast.CreateTaskStatement:
		construct, hint, pos = "Snowflake CREATE TASK", "schedule the statement with the target's own scheduler", s.Pos
	case *ast.MaterializedViewLogStatement:
		construct, hint, pos = "Oracle "+s.TokenLiteral(), "materialized view logs are Oracle-specific", s.Pos
	case *ast.AlterCompileStatement:
		construct, hint, pos = "Oracle "+s.TokenLiteral()+" ... COMPILE", "recompiling a stored unit is Oracle-specific", s.Pos
	case *ast.CreateTriggerStatement:
		// The same rule as the verbatim unit (proceduralUnitError), so a
		// PostgreSQL trigger stays refused for Redshift, which has none.
		if e := proceduralUnitError(&ast.UtilityStatement{Kind: "CREATE TRIGGER", Text: s.Text}, from, to, s.Pos); e != nil {
			return e
		}
		return nil
	default:
		return nil
	}
	return &UnsupportedConstructError{Construct: construct, Pos: pos, Target: to, Hint: hint}
}
