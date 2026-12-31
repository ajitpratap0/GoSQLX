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
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Expression and DML forms that only some engines read (#1149); see
// engine_syntax.go for the statement and clause forms.

var (
	hzArrayQuantifier = &hazard{name: "ANY / ALL (array)", accepts: []keywords.SQLDialect{dPostgres},
		hint: "use IN with a list, or a subquery"}
	hzBinaryPrefix = &hazard{name: "BINARY expression", accepts: []keywords.SQLDialect{dMySQL, dMariaDB},
		hint: "cast to the target's binary type, or compare with a binary collation"}
	hzTryCast = &hazard{name: "TRY_CAST", accepts: []keywords.SQLDialect{dSQLServer, dSnowflake},
		hint: "use CAST after filtering out values that do not convert"}
	hzFetchPercent = &hazard{name: "FETCH ... PERCENT", accepts: []keywords.SQLDialect{dOracle},
		hint: "compute the number of rows first"}
	hzLockWait    = &hazard{name: "FOR UPDATE WAIT n", accepts: []keywords.SQLDialect{dOracle, dMariaDB}, hint: "set the target's lock timeout"}
	hzDeleteUsing = &hazard{name: "DELETE with several tables", accepts: []keywords.SQLDialect{dPostgres, dSnowflake},
		hint: "use WHERE EXISTS (SELECT ...)"}
	hzOverriding = &hazard{name: "INSERT ... OVERRIDING SYSTEM | USER VALUE", accepts: []keywords.SQLDialect{dPostgres},
		hint: "use the target's own way to insert identity values"}
	hzConflictConstraint = &hazard{name: "ON CONFLICT ON CONSTRAINT", accepts: []keywords.SQLDialect{dPostgres},
		hint: "name the constraint's columns: ON CONFLICT (a, b)"}
	hzReturningInto = &hazard{name: "RETURNING ... INTO", accepts: []keywords.SQLDialect{dOracle},
		hint: "drop INTO and read the returned rows in the client"}
	hzTruncateStorage = &hazard{name: "TRUNCATE ... DROP | REUSE STORAGE", accepts: []keywords.SQLDialect{dOracle}, hint: "leave the clause out"}
	hzRefreshOptions  = &hazard{name: "Oracle materialized view BUILD / REFRESH options", accepts: []keywords.SQLDialect{dOracle},
		hint: "refresh the view with a job"}
)

// checkEngineForms checks one node; checkEngineSyntax calls it for the types
// it does not handle.
func (w *hazardWalk) checkEngineForms(n engineNode, v reflect.Value, pos models.Location) {
	switch n {
	case engineDefault:
		if w.to == dSQLite {
			w.syntaxError("DEFAULT as a value", "leave the column out of the INSERT, or write its default value", pos)
		}
	case engineUnary:
		if u := addr[ast.UnaryExpression](v); u != nil && u.Operator == ast.MySQLBinary {
			w.requireChecked(hzBinaryPrefix, pos)
		}
	case engineCast:
		if c := addr[ast.CastExpression](v); c != nil && c.Try {
			w.requireChecked(hzTryCast, pos)
		}
	case engineCollate:
		if c := addr[ast.CollateExpression](v); c != nil {
			w.checkCollation(c, pos)
		}
	case engineAnyAll:
		if a := addr[ast.AnyAllExpression](v); a != nil {
			// SOME (subquery) is ANY (subquery) in every engine.
			if _, ok := a.Array.(*ast.SubqueryExpression); ok {
				w.requireChecked(hzQuantified, pos)
			} else {
				w.requireChecked(hzArrayQuantifier, pos)
			}
		}
	case engineFetch:
		if f := addr[ast.FetchClause](v); f != nil && f.IsPercent {
			w.requireChecked(hzFetchPercent, pos)
		}
	case engineForClause:
		if f := addr[ast.ForClause](v); f != nil && f.Wait != nil {
			w.requireChecked(hzLockWait, pos)
		}
	case engineOnConflict:
		if c := addr[ast.OnConflict](v); c != nil && c.Constraint != "" {
			w.requireChecked(hzConflictConstraint, pos)
		}
	case engineInsertDialect:
		if x := addr[ast.InsertDialectFields](v); x != nil && x.Overriding != "" {
			w.requireChecked(hzOverriding, pos)
		}
	case engineUpdate:
		if s := addr[ast.UpdateStatement](v); s != nil {
			w.unqualifySetTargets(s, pos)
			w.checkDMLTarget(s.Extras, pos)
		}
	case engineDelete:
		if s := addr[ast.DeleteStatement](v); s != nil {
			// MySQL and MariaDB repeat the target in USING and join it there,
			// which PostgreSQL and Snowflake reject; theirs leave it out,
			// which MySQL rejects (Unknown table in MULTI DELETE).
			switch {
			case len(s.Using) == 0 || sameFamily(w.from, w.to):
			case mysqlFamily(w.from) && w.to == dPostgres:
				w.syntaxError("MySQL multi-table DELETE", "leave the target table out of USING and move its join condition to WHERE", pos)
			default:
				w.requireChecked(hzDeleteUsing, pos)
			}
			w.checkDMLTarget(s.Extras, pos)
		}
	case engineReplace:
		// REPLACE t SET a = 1 is REPLACE INTO t (a) VALUES (1), the only
		// spelling SQLite reads.
		if s := addr[ast.ReplaceStatement](v); s != nil && w.to == dSQLite {
			s.SetSyntax, s.NoInto = false, false
		}
	case engineCreateIndex:
		if s := addr[ast.CreateIndexStatement](v); s != nil {
			if s.IfNotExists && (w.to == dMySQL || w.to == dSQLServer) {
				w.syntaxError("CREATE INDEX IF NOT EXISTS", "create the index only when the target's catalog does not list it", pos)
			}
			if w.to == dSQLite {
				w.checkSQLiteIndex(s, pos)
			}
		}
	}
}

// checkDMLTarget checks the UPDATE and DELETE forms kept in DMLTargetFields.
func (w *hazardWalk) checkDMLTarget(x *ast.DMLTargetFields, pos models.Location) {
	if x == nil {
		return
	}
	if len(x.ReturningInto) > 0 {
		w.requireChecked(hzReturningInto, pos)
	}
	for i := range x.Tables {
		if x.Tables[i].Subquery != nil && w.to != dOracle {
			w.syntaxError("UPDATE or DELETE of a subquery", "name the table and move the subquery's condition to WHERE", pos)
			return
		}
	}
}

// unqualifySetTargets writes SET u.a = 1 as SET a = 1 for PostgreSQL and
// SQLite, which read only a bare column there. It does so for an UPDATE of
// one table qualified with that table's own name or alias, where the two
// mean the same, and refuses every other qualified column.
func (w *hazardWalk) unqualifySetTargets(s *ast.UpdateStatement, pos models.Location) {
	if w.from == dPostgres || w.to != dPostgres && w.to != dSQLite || !w.checksTarget() {
		return
	}
	single := len(s.From) == 0 && (s.Extras == nil || len(s.Extras.Tables) == 0 && len(s.Extras.Joins) == 0)
	name := s.Alias
	if name == "" {
		name = s.TableName
	}
	refused := false
	bare := func(e ast.Expression) {
		id, ok := e.(*ast.Identifier)
		if !ok || id == nil || id.Table == "" {
			return
		}
		if single && strings.EqualFold(id.Table, name) {
			id.Table = ""
			return
		}
		if !refused {
			refused = true
			w.syntaxError("UPDATE ... SET "+id.Table+"."+id.Name, "name the table after UPDATE and write the column without a qualifier", pos)
		}
	}
	for i := range s.Assignments {
		if tuple, ok := s.Assignments[i].Column.(*ast.TupleExpression); ok && tuple != nil {
			for _, e := range tuple.Expressions {
				bare(e)
			}
			continue
		}
		bare(s.Assignments[i].Column)
	}
}

// checkCollation refuses a collation written as a string (ClickHouse), one of
// SQLite's own collations, and nothing else: whether a named collation exists
// depends on the server.
func (w *hazardWalk) checkCollation(c *ast.CollateExpression, pos models.Location) {
	switch {
	case c.Literal && w.to != dClickHouse:
		w.syntaxError("COLLATE with a string", "name a collation of the target", pos)
	case w.from == dSQLite && slices.Contains([]string{"NOCASE", "BINARY", "RTRIM"}, strings.ToUpper(c.Collation)):
		w.syntaxError("SQLite COLLATE "+strings.ToUpper(c.Collation), "name a collation of the target", pos)
	}
}

// checkSQLiteIndex checks an index for SQLite: the schema belongs to the
// index name, not the table, and a key takes no NULLS FIRST or NULLS LAST. An
// order that is SQLite's own (nulls sort as the smallest value) is dropped.
func (w *hazardWalk) checkSQLiteIndex(s *ast.CreateIndexStatement, pos models.Location) {
	if strings.Contains(s.Table, ".") {
		w.syntaxError("CREATE INDEX ... ON schema.table", "write CREATE INDEX schema.name ON table", pos)
	}
	for i := range s.Columns {
		c := &s.Columns[i]
		desc := strings.EqualFold(c.Direction, "DESC")
		switch {
		case c.NullsFirst && !desc:
			c.NullsFirst = false
		case c.NullsLast && desc:
			c.NullsLast = false
		case c.NullsFirst || c.NullsLast:
			w.syntaxError("NULLS FIRST | LAST in an index", "SQLite sorts nulls first in ascending order", pos)
			return
		}
	}
}

// checkCallName refuses calls the target cannot read because of the
// function's name.
func (w *hazardWalk) checkCallName(f *ast.FunctionCall, pos models.Location) {
	if f.NameQuote != 0 {
		return
	}
	name := strings.ToUpper(f.Name)
	switch name {
	case "ISNULL":
		// SQL Server's ISNULL replaces a missing value. The source call
		// tests for NULL and can serve as either a predicate or a number.
		if w.to == dSQLServer && (mysqlFamily(w.from) || w.from == dClickHouse) && len(f.Arguments) == 1 {
			w.syntaxError("one-argument ISNULL", "use x IS NULL in a predicate or CASE WHEN x IS NULL THEN 1 ELSE 0 END for a number", pos)
		}
	case "TIME":
		if w.from == dSQLite && w.to == dPostgres {
			w.syntaxError("SQLite time()", "choose a PostgreSQL time expression and check the time zone and modifiers", pos)
		}
	case "CONVERT":
		// In CONVERT(value, CHAR(n)) the parser represents the type
		// argument as a call. PostgreSQL reads these names as type syntax.
		if mysqlFamily(w.from) && w.to == dPostgres && len(f.Arguments) == 2 {
			if typ, ok := f.Arguments[1].(*ast.FunctionCall); ok && typ != nil && typ.NameQuote == 0 {
				switch strings.ToUpper(typ.Name) {
				case "CHAR", "NCHAR", "CHARACTER", "VARCHAR", "TIME", "TIMESTAMP",
					"DECIMAL", "DEC", "NUMERIC", "FLOAT", "REAL", "INTEGER":
					w.syntaxError("CONVERT with a parameterized type", "use CAST with the intended PostgreSQL type and check truncation and rounding", pos)
				}
			}
		}
	case "ANY":
		// The aggregate ClickHouse's any(x); ANY is a keyword elsewhere.
		if w.to != dClickHouse {
			w.syntaxError("ClickHouse any()", "use ANY_VALUE() where the target has it", pos)
		}
	case "DEFAULT":
		if !mysqlFamily(w.to) {
			w.syntaxError("DEFAULT(column)", "write the column's default value", pos)
		}
	case "CURRENT_USER", "SESSION_USER":
		if mysqlFamily(w.from) && (w.to == dPostgres || w.to == dSQLServer) {
			w.syntaxError(name+"()", "MySQL returns user@host; the target's "+name+" is the user name alone", pos)
		}
	case "CURRENT_TIMESTAMP", "CURRENT_TIME", "LOCALTIME", "LOCALTIMESTAMP":
		if len(f.Arguments) > 0 && (w.to == dSQLite || w.to == dSQLServer) {
			w.syntaxError(name+" with a precision", "use the target's date and time functions", pos)
		}
	case "XMLELEMENT", "XMLFOREST":
		if w.from == dOracle {
			w.syntaxError("Oracle "+name, "", pos)
		}
	case "TRY_PARSE", "TRY_CONVERT":
		if w.from == dSQLServer {
			w.syntaxError("SQL Server "+name, "", pos)
		}
	case "COLUMN_GET", "COLUMN_CREATE", "COLUMN_ADD":
		if w.from == dMariaDB {
			w.syntaxError("MariaDB dynamic columns ("+name+")", "use the target's JSON type", pos)
		}
	default:
		if w.to == dSQLite && f.NameDots() == 0 && strings.Contains(f.Name, ".") {
			w.syntaxError("schema-qualified function "+f.Name, "SQLite functions have no schema", pos)
		}
	}
}
