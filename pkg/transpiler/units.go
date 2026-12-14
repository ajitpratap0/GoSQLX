// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// checkStatementUnit refuses top-level statements kept as written whose
// meaning belongs to the source engine, for every target of another family
// (generic keeps them as written):
//
//   - SQL-level prepared statements (checkPreparedStatement).
//   - Procedural units (routines, triggers, blocks) for BigQuery and
//     Redshift. The other targets get the same rule from the hazard walk
//     (checkTarget); these two have no support table, so before #1043 the
//     unit was copied, and its placeholders (Oracle :NEW) were reported as
//     bind parameters. A PostgreSQL unit is kept for Redshift only when
//     Redshift runs it (pgUnitRuns: PL/pgSQL procedures, SQL and plpythonu
//     UDFs; no DO, triggers or PL/pgSQL functions).
func checkStatementUnit(stmt ast.Statement, from, to keywords.SQLDialect) error {
	u, ok := stmt.(*ast.UtilityStatement)
	if !ok || u == nil || from == to || to == dGeneric {
		return nil
	}
	if e := checkPreparedStatement(u, from, to); e != nil {
		return e
	}
	if !hazardKnown(to) && proceduralUnitRefused(u, from, to) {
		return &UnsupportedConstructError{Construct: u.Kind + " (procedural body kept as written)", Pos: u.Pos, Target: to,
			Hint: "rewrite the body in the target's procedural language"}
	}
	return nil
}

// checkPreparedStatement checks the SQL-level prepared-statement commands of
// MySQL and MariaDB (PREPARE s FROM 'text', EXECUTE s [USING @v, ...],
// DEALLOCATE PREPARE s) and of PostgreSQL and Redshift (PREPARE s [(types)]
// AS statement, EXECUTE s [(values)], DEALLOCATE [PREPARE] s | ALL). Checked
// on PostgreSQL 17 and MySQL 8.4: each engine rejects the other's PREPARE,
// an EXECUTE that passes values and (MySQL) DEALLOCATE without PREPARE, and
// runs EXECUTE s and DEALLOCATE PREPARE s alike, so those two are kept
// between the families. No other target has these commands (SQL Server
// EXECUTE s runs a stored procedure).
func checkPreparedStatement(u *ast.UtilityStatement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	switch u.Kind {
	case "PREPARE", "EXECUTE", "DEALLOCATE":
	default:
		return nil
	}
	if !mysqlFamily(from) && !pgFamily(from) || sameFamily(from, to) {
		return nil
	}
	words := strings.Fields(strings.TrimRight(strings.TrimSpace(u.Text), "; \t\n"))
	reason := ""
	switch {
	case !mysqlFamily(to) && !pgFamily(to):
		reason = fmt.Sprintf("%s has no SQL-level prepared statements", to)
	case u.Kind == "PREPARE" && pgFamily(to):
		reason = fmt.Sprintf("%s writes PREPARE name [(types)] AS statement", to)
	case u.Kind == "PREPARE":
		reason = fmt.Sprintf("%s writes PREPARE name FROM 'statement'", to)
	case u.Kind == "EXECUTE" && (len(words) != 2 || !isBareWordValue(words[1])):
		if pgFamily(to) {
			reason = fmt.Sprintf("%s passes values as EXECUTE name (values)", to)
		} else {
			reason = fmt.Sprintf("%s passes values as EXECUTE name USING @variables", to)
		}
	case u.Kind == "DEALLOCATE" && mysqlFamily(to) &&
		(len(words) != 3 || !strings.EqualFold(words[1], "PREPARE") || !isBareWordValue(words[2]) || strings.EqualFold(words[2], "ALL")):
		reason = fmt.Sprintf("%s writes DEALLOCATE PREPARE name", to)
	case u.Kind == "DEALLOCATE" && pgFamily(to) &&
		(len(words) != 3 || !strings.EqualFold(words[1], "PREPARE") || !isBareWordValue(words[2])):
		reason = fmt.Sprintf("%s writes DEALLOCATE [PREPARE] name", to)
	default:
		return nil
	}
	construct := dialectName(from) + " " + u.Kind + " (prepared statement)"
	return &UnsupportedConstructError{Construct: construct, Pos: u.Pos, Target: to,
		Reason: fmt.Sprintf("%s is not supported in %s: %s", construct, to, reason),
		Hint:   "prepare and run the statement through the target's driver, or in its own syntax"}
}
