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
// the refusal names the statement, not something inside it. Like the other
// target checks (checkTarget), it applies to the targets the hazard tables
// know; a generic target is written unchecked.
func typedUtilityRefusal(stmt ast.Statement, from, to keywords.SQLDialect) error {
	if from == to || !hazardKnown(to) {
		return nil
	}
	var construct, hint string
	var pos models.Location
	switch s := stmt.(type) {
	case *ast.CopyIntoStatement:
		construct, hint, pos = "Snowflake COPY INTO", "load or unload files with the target's own bulk-load command", s.Pos
	case *ast.CreateTaskStatement:
		construct, hint, pos = "Snowflake CREATE TASK", "schedule the statement with the target's own scheduler", s.Pos
	case *ast.MaterializedViewLogStatement:
		construct, hint, pos = "Oracle "+s.TokenLiteral(), "materialized view logs are Oracle-specific", s.Pos
	case *ast.AlterCompileStatement:
		construct, hint, pos = "Oracle "+s.TokenLiteral()+" ... COMPILE", "recompiling a stored unit is Oracle-specific", s.Pos
	case *ast.CreateTriggerStatement:
		if !proceduralUnitRefused("CREATE TRIGGER", from, to) {
			return nil
		}
		construct, hint, pos = "CREATE TRIGGER (procedural body kept as written)", "rewrite the body in the target's procedural language", s.Pos
	default:
		return nil
	}
	return &UnsupportedConstructError{Construct: construct, Pos: pos, Target: to, Hint: hint}
}
