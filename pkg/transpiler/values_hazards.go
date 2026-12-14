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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A VALUES query is accepted in different positions by each engine (#1041
// follow-up). The rules write MySQL's VALUES ROW(1), ROW(2) as VALUES (1),
// (2) for every other target, so a MySQL VALUES query reaches all of them,
// and the position is checked here instead of copying it:
//
//   - SQL Server takes a table value constructor only as a derived table
//     (FROM, MERGE USING) whose columns are named (Msg 8155 otherwise), or
//     as the rows of INSERT ... VALUES.
//   - Oracle 19c, the supported target, has no VALUES query; 23ai has one
//     in FROM only (IN (VALUES ...) is ORA-63813). The derived table is kept,
//     as the hzInValues hint advises.
//   - ClickHouse 26.11 rejects a VALUES statement and a VALUES set operand
//     (Code 62) and runs VALUES as a scalar, IN or ANY subquery, a CTE body
//     and a derived table.
//   - PostgreSQL, MySQL, MariaDB and SQLite run every position.
//
// EXISTS (VALUES ...) and CREATE VIEW ... AS VALUES fail the target re-parse
// already for the engines that reject them.

// valuesPlace is the position of a VALUES query in its statement.
type valuesPlace uint8

const (
	// valuesSubquery: a scalar, ANY or ALL subquery, a CTE body and every
	// other query position not listed below.
	valuesSubquery valuesPlace = iota
	// valuesStatement: the statement itself or an operand of a set operation.
	valuesStatement
	// valuesFrom: a derived table.
	valuesFrom
	// valuesIn: the list of IN (VALUES ...), checked by hzInValues.
	valuesIn
)

const valuesHint = "write it as SELECT ... FROM (VALUES ...) AS x (a, b)"

var (
	valuesType = reflect.TypeFor[ast.Values]()
	setOpType  = reflect.TypeFor[ast.SetOperation]()

	hzValuesStatement = &hazard{name: "VALUES query as a statement or set operand",
		accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite}, hint: valuesHint, manual: true}
	hzValuesSubquery = &hazard{name: "VALUES query outside FROM",
		accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dClickHouse}, hint: valuesHint, manual: true}
	hzValuesNoColumns = &hazard{name: "VALUES derived table without column names",
		accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dOracle, dClickHouse},
		hint:    "name the columns: (VALUES ...) AS x (a, b)"}
)

// placeValues records that q, when it is a VALUES query, sits at p.
func (w *hazardWalk) placeValues(q ast.Statement, p valuesPlace) {
	v, ok := q.(*ast.Values)
	if !ok || v == nil {
		return
	}
	if w.valuesAt == nil {
		w.valuesAt = make(map[*ast.Values]valuesPlace)
	}
	w.valuesAt[v] = p
}

// visitValues places the VALUES queries a node holds, and checks a VALUES
// query against the target when the walk reaches it. The walk visits a node
// before its children, so a VALUES query is placed before it is checked.
func (w *hazardWalk) visitValues(t reflect.Type, v reflect.Value, pos models.Location) {
	switch t {
	case tableRefType:
		r := addr[ast.TableReference](v)
		if r == nil || r.Modifiers == nil || r.Modifiers.Values == nil {
			return
		}
		w.placeValues(r.Modifiers.Values, valuesFrom)
		if r.ColumnAliases == nil || len(r.ColumnAliases.Names) == 0 {
			w.requireChecked(hzValuesNoColumns, pos)
		}
	case setOpType:
		if s := addr[ast.SetOperation](v); s != nil {
			w.placeValues(s.Left, valuesStatement)
			w.placeValues(s.Right, valuesStatement)
		}
	case inExprType:
		if in := addr[ast.InExpression](v); in != nil {
			w.placeValues(in.Subquery, valuesIn)
		}
	case valuesType:
		x := addr[ast.Values](v)
		if x == nil {
			return
		}
		switch w.valuesAt[x] {
		case valuesStatement:
			w.requireChecked(hzValuesStatement, pos)
		case valuesSubquery:
			w.requireChecked(hzValuesSubquery, pos)
		}
	}
}

// checkValuesCall refuses a call named VALUES for a target outside the
// MySQL family and reports whether it did. MySQL and MariaDB targets refuse
// it in the rules (valuesFunctionStep) unless the source is one of them.
//
//   - From MySQL and MariaDB it is the function VALUES(col), which names the
//     new row only in ON DUPLICATE KEY UPDATE and returns NULL elsewhere. No
//     other engine has it.
//   - Every other source but ClickHouse (the table function values(...) in
//     FROM) and generic reads x IN (VALUES (1), (2)) as a call when its
//     engine has no table value constructor there (Oracle 23ai: ORA-63813;
//     SQL Server: syntax error), so the call has no meaning to translate.
func (w *hazardWalk) checkValuesCall(f *ast.FunctionCall, pos models.Location) bool {
	if !strings.EqualFold(f.Name, "VALUES") || mysqlFamily(w.to) || !w.checksTarget() ||
		w.from == dClickHouse || w.from == keywords.DialectGeneric {
		return false
	}
	e := &UnsupportedConstructError{Construct: "VALUES(...)", Pos: pos, Target: w.to,
		Hint: "use IN (SELECT v FROM (VALUES ...) AS x (v)), or list the values",
		Reason: "VALUES(...) in an expression is not valid " + string(w.from) +
			" (it has no VALUES function and no VALUES list there) and is not translated to " + string(w.to)}
	if mysqlFamily(w.from) {
		e.Hint = "write the value itself; ON DUPLICATE KEY UPDATE has no equivalent in " + string(w.to)
		e.Reason = "the " + string(w.from) + " function VALUES(col) names the new row of ON DUPLICATE KEY UPDATE" +
			" and has no equivalent in " + string(w.to)
	}
	w.found = append(w.found, e)
	return true
}
