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
//   - Oracle ALTER VIEW and ALTER MATERIALIZED VIEW actions that only Oracle
//     has (checkOracleAlterView).
//   - Procedural units (routines, triggers, blocks) for BigQuery and
//     Redshift. The other targets get the same rule from the hazard walk
//     (checkTarget); these two have no support table, so before #1043 the
//     unit was copied, and its placeholders (Oracle :NEW) were reported as
//     bind parameters. A PostgreSQL unit is kept for Redshift only when
//     Redshift runs it (pgUnitRefusal: PL/pgSQL procedures, SQL and
//     plpythonu UDFs written in Redshift's grammar of the command; no DO,
//     triggers or PL/pgSQL functions).
func checkStatementUnit(stmt ast.Statement, from, to keywords.SQLDialect) error {
	u, ok := stmt.(*ast.UtilityStatement)
	if !ok || u == nil || from == to {
		return nil
	}
	if u.Administrative {
		if err := administrativeRefusal(u, from, to); err != nil {
			return err
		}
	}
	if to == dGeneric {
		return nil
	}
	if e := checkPreparedStatement(u, from, to); e != nil {
		return e
	}
	if e := checkVerbatimUtility(u, from, to); e != nil {
		return e
	}
	if e := checkOracleAlterView(u, from, to); e != nil {
		return e
	}
	if !hazardKnown(to) {
		if e := proceduralUnitError(u, from, to, u.Pos); e != nil {
			return e
		}
	}
	return nil
}

// checkVerbatimUtility refuses commands that only their own engine has and
// that the parsers of some targets read as an unchecked statement, so the
// check of the output does not find them.
func checkVerbatimUtility(u *ast.UtilityStatement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	construct, hint := "", ""
	switch u.Kind {
	case "CREATE CLUSTER", "CREATE CONTROLFILE":
		construct = "Oracle " + u.Kind
	case "EXECUTE":
		if from == dSQLServer && hasWord(u.Text, 1, "AS") {
			construct, hint = "EXECUTE AS", "set the session role with the target's own command"
		}
	case "RENAME":
		if mysqlFamily(from) && !mysqlFamily(to) && hasWord(u.Text, 1, "USER") {
			construct, hint = "RENAME USER", "rename the account with the target's ALTER USER command"
		}
	case "ALTER FUNCTION", "ALTER PROCEDURE", "ALTER TRIGGER":
		if sameFamily(from, to) && (to != dRedshift || u.Kind != "ALTER TRIGGER" && renamesOrOwns(u.Text)) ||
			to == dSnowflake && renamesOrOwns(u.Text) && containsFold(u.Text, "rename") {
			return nil
		}
		construct, hint = u.Kind, "change the routine with the target's own command"
	}
	if construct == "" {
		return nil
	}
	return &UnsupportedConstructError{Construct: construct, Pos: u.Pos, Target: to, Hint: hint}
}

// hasWord reports whether the word of text at index i is word.
func hasWord(text string, i int, word string) bool {
	words := sqlWords(text)
	return i < len(words) && words[i] == word
}

// renamesOrOwns reports whether an ALTER statement ends in RENAME TO name or
// OWNER TO name, which are written alike on PostgreSQL and Redshift.
func renamesOrOwns(text string) bool {
	words := sqlWords(text)
	n := len(words)
	return n >= 5 && words[n-2] == "TO" && (words[n-3] == "RENAME" || words[n-3] == "OWNER")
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

// checkOracleAlterView refuses an Oracle ALTER VIEW whose action only Oracle
// has, for every other target: COMPILE, READ ONLY, READ WRITE, EDITIONABLE,
// NONEDITIONABLE, and the view constraint actions ADD constraint, MODIFY
// CONSTRAINT and DROP {CONSTRAINT | PRIMARY KEY | UNIQUE}; and Oracle ALTER
// MATERIALIZED VIEW ... COMPILE. The statement is kept as written, and the
// target parsers of PostgreSQL, MySQL, MariaDB, SQL Server, Snowflake,
// BigQuery and Redshift accepted it, so before this check it was copied:
// MariaDB 11.8 rejects ALTER VIEW v COMPILE with ER 1064 (syntax error), and
// none of these engines has the actions. Recompiling, editioning and view
// constraints are Oracle's, so dropping the statement is not a translation.
// Other ALTER VIEW forms are left as before, and so are the other ALTER
// MATERIALIZED VIEW forms: PostgreSQL and Snowflake have the statement, and
// its Oracle-only clauses (REFRESH, ENABLE QUERY REWRITE, CONSIDER FRESH)
// are outside this check. sqlWords reads a dotted or delimited name as one
// word, so the action is the fourth word (the fifth after MATERIALIZED).
func checkOracleAlterView(u *ast.UtilityStatement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	if from != dOracle || to == dOracle {
		return nil
	}
	switch u.Kind {
	case "ALTER VIEW":
	case "ALTER MATERIALIZED":
		if w := sqlWords(u.Text); len(w) > 4 && w[2] == "VIEW" && w[4] == "COMPILE" {
			return &UnsupportedConstructError{Construct: "Oracle ALTER MATERIALIZED VIEW ... COMPILE", Pos: u.Pos, Target: to,
				Hint: "recompiling a materialized view is Oracle-specific"}
		}
		return nil
	default:
		return nil
	}
	action := oracleAlterViewAction(sqlWords(u.Text), 3)
	if action == "" {
		return nil
	}
	hint := "this ALTER VIEW action is Oracle-specific"
	switch action {
	case "COMPILE":
		hint = "recompiling a view is Oracle-specific; the target revalidates views itself"
	case "READ ONLY", "READ WRITE":
		hint = "read-only views are Oracle-specific; use the target's privileges instead"
	case "EDITIONABLE", "NONEDITIONABLE":
		hint = "edition-based redefinition is Oracle-specific"
	}
	return &UnsupportedConstructError{Construct: "Oracle ALTER VIEW ... " + action, Pos: u.Pos, Target: to, Hint: hint}
}

// oracleAlterViewAction returns the Oracle-only action of an ALTER VIEW
// whose words (sqlWords) hold the action at index i, after ALTER VIEW and
// the view name, or "" for any other action.
func oracleAlterViewAction(words []string, i int) string {
	if i >= len(words) {
		return ""
	}
	next := ""
	if i+1 < len(words) {
		next = words[i+1]
	}
	switch w := words[i]; w {
	case "COMPILE", "EDITIONABLE", "NONEDITIONABLE":
		return w
	case "READ":
		if next == "ONLY" || next == "WRITE" {
			return "READ " + next
		}
	case "ADD":
		switch next {
		case "CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN":
			return "ADD constraint"
		}
	case "MODIFY":
		if next == "CONSTRAINT" {
			return "MODIFY CONSTRAINT"
		}
	case "DROP":
		switch next {
		case "CONSTRAINT":
			return "DROP CONSTRAINT"
		case "PRIMARY":
			return "DROP PRIMARY KEY"
		case "UNIQUE":
			return "DROP UNIQUE"
		}
	}
	return ""
}
