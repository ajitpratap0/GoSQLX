// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package transpiler

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Calls the target engine rejects by their name or shape (#1149): written in
// the target's form where it has an exact one, refused elsewhere.

// callHome says which engines read a call with the source's meaning.
type callHome struct {
	from []keywords.SQLDialect // the sources whose function this is; nil is any
	in   []keywords.SQLDialect // the targets that have it
	hint string
}

var (
	clickHouseOnly = []keywords.SQLDialect{dClickHouse}
	sqliteOnly     = []keywords.SQLDialect{dSQLite}
	snowflakeOnly  = []keywords.SQLDialect{dSnowflake}
	mysqlOnly      = []keywords.SQLDialect{dMySQL, dMariaDB}
)

const (
	hintSQLiteDate = "write the target's date functions; SQLite reads and returns UTC text"
	hintNoSuchCall = "the target has no such function"
)

// It is built on first use, so that programs that never translate do not hold it.
var callHomes = sync.OnceValue(func() map[string]callHome {
	return map[string]callHome{
		"TOSTARTOFINTERVAL": {in: clickHouseOnly, hint: "use the target's date truncation"},
		"ARRAYJOIN":         {in: clickHouseOnly, hint: "join a table of the values"},
		"RANGE":             {from: clickHouseOnly, in: clickHouseOnly, hint: "generate the numbers with a recursive CTE"},
		"DOMAIN":            {from: clickHouseOnly, in: clickHouseOnly, hint: hintNoSuchCall},
		"PATH":              {from: clickHouseOnly, in: clickHouseOnly, hint: hintNoSuchCall},
		"PROTOCOL":          {from: clickHouseOnly, in: clickHouseOnly, hint: hintNoSuchCall},

		"DATETIME":      {from: sqliteOnly, in: sqliteOnly, hint: hintSQLiteDate},
		"TIME":          {from: sqliteOnly, in: sqliteOnly, hint: hintSQLiteDate},
		"JULIANDAY":     {from: sqliteOnly, in: sqliteOnly, hint: hintSQLiteDate},
		"UNIXEPOCH":     {from: sqliteOnly, in: sqliteOnly, hint: hintSQLiteDate},
		"STRFTIME":      {from: sqliteOnly, in: sqliteOnly, hint: hintSQLiteDate},
		"RANDOM":        {from: sqliteOnly, in: sqliteOnly, hint: "SQLite returns a signed 64-bit integer, other engines a fraction"},
		"JSON":          {from: sqliteOnly, in: sqliteOnly, hint: "cast to the target's JSON type"},
		"JSONB":         {from: sqliteOnly, in: sqliteOnly, hint: "cast to the target's JSON type"},
		"JSONB_EXTRACT": {from: sqliteOnly, in: sqliteOnly, hint: "use the target's JSON functions"},

		"CURRENT_ACCOUNT":   {in: snowflakeOnly, hint: hintNoSuchCall},
		"CURRENT_REGION":    {in: snowflakeOnly, hint: hintNoSuchCall},
		"CURRENT_WAREHOUSE": {in: snowflakeOnly, hint: hintNoSuchCall},
		"HASH":              {from: snowflakeOnly, in: snowflakeOnly, hint: hintNoSuchCall},
		"BITOR_AGG":         {from: snowflakeOnly, in: snowflakeOnly, hint: hintNoSuchCall},
		"BOOLAND_AGG":       {in: snowflakeOnly, hint: "aggregate a CASE of 1 and 0 with MIN()"},
		"BOOLOR_AGG":        {in: snowflakeOnly, hint: "aggregate a CASE of 1 and 0 with MAX()"},

		"CONTAINS": {in: nil, hint: "search a substring with the target's position function, or words with its full-text search"},

		"BOOL_AND": {in: []keywords.SQLDialect{dPostgres, dClickHouse}, hint: "aggregate a CASE of 1 and 0 with MIN()"},
		"BOOL_OR":  {in: []keywords.SQLDialect{dPostgres, dClickHouse}, hint: "aggregate a CASE of 1 and 0 with MAX()"},
		"EVERY":    {in: []keywords.SQLDialect{dPostgres}, hint: "aggregate a CASE of 1 and 0 with MIN()"},

		"GENERATE_SERIES": {in: []keywords.SQLDialect{dPostgres}, hint: "generate the rows with a recursive CTE"},
		"SETVAL":          {from: []keywords.SQLDialect{dPostgres}, in: []keywords.SQLDialect{dPostgres}, hint: "use the target's ALTER SEQUENCE ... RESTART"},
		"NEXTVAL":         {from: []keywords.SQLDialect{dPostgres}, in: []keywords.SQLDialect{dPostgres}, hint: "use the target's sequence syntax"},
		"CURRVAL":         {from: []keywords.SQLDialect{dPostgres}, in: []keywords.SQLDialect{dPostgres}, hint: "use the target's sequence syntax"},

		"AES_ENCRYPT": {in: mysqlOnly, hint: "use the target's encryption functions"},
		"AES_DECRYPT": {in: mysqlOnly, hint: "use the target's encryption functions"},
		"COMPRESS":    {from: mysqlOnly, in: mysqlOnly, hint: "the format of the compressed value differs"},
		"UNCOMPRESS":  {in: mysqlOnly, hint: "the format of the compressed value differs"},
	}
})

func inDialects(list []keywords.SQLDialect, d keywords.SQLDialect) bool {
	for _, x := range list {
		if x == d {
			return true
		}
	}
	return false
}

// adaptShape writes a call in the target's form. The caller has excluded
// quoted names.
func (w *hazardWalk) adaptShape(f *ast.FunctionCall, name string) ast.Expression {
	plain := f.Over == nil && f.Filter == nil && !f.Distinct && len(f.OrderBy) == 0 && len(f.WithinGroup) == 0
	args := f.Arguments
	switch name {
	case "COUNT_BIG":
		if w.from == dSQLServer && w.to != dSQLServer {
			f.Name = "COUNT"
		}
	case "GROUPING":
		if len(args) > 1 && (w.to == dSQLServer || w.to == dOracle) {
			// The same bits in the same order.
			f.Name = "GROUPING_ID"
		}
	case "SUBSTR":
		// The two agree from the first character on.
		if w.to == dSQLServer && len(args) == 3 && countLiteral(args[1]) && !isNumber(args[1], "0") && countLiteral(args[2]) {
			f.Name = "SUBSTRING"
		}
	case "ROUND":
		if len(args) == 1 && w.to == dSQLServer {
			f.Arguments = append(f.Arguments, intLiteral("0"))
		}
	case "BOOL_AND", "EVERY", "BOOL_OR":
		// A condition is 1 or 0 in MySQL and MariaDB.
		if mysqlFamily(w.to) && w.from == dPostgres && len(args) == 1 && !f.Distinct {
			if f.Name = "MIN"; name == "BOOL_OR" {
				f.Name = "MAX"
			}
		}
	case "CURRENT_ROLE":
		if w.to == dPostgres && len(args) == 0 && plain {
			return &ast.Identifier{Name: "CURRENT_ROLE", Pos: f.Pos}
		}
	case "MAX", "MIN":
		if w.from == dSQLite && w.to != dSQLite && len(args) > 1 {
			if !mysqlFamily(w.to) {
				w.refuseGap(name+"() of several values", "write GREATEST or LEAST and test the values for NULL, which makes SQLite return NULL", f.Pos)
				return f
			}
			// NULL when any value is NULL, as in SQLite.
			if f.Name = "GREATEST"; name == "MIN" {
				f.Name = "LEAST"
			}
		}
	case "DATE", "DATETIME":
		if w.from == dSQLite && mysqlFamily(w.to) && len(args) == 1 && isString(args[0], "now") {
			f.Arguments = nil
			if f.Name = "UTC_DATE"; name == "DATETIME" {
				f.Name = "UTC_TIMESTAMP"
			}
			return f
		}
		if name == "DATE" && mysqlFamily(w.from) && w.to == dSQLServer && len(args) == 1 && plain {
			return &ast.CastExpression{Expr: args[0], Type: "DATE"}
		}
	case "DATEDIFF":
		return w.adaptDateDiff(f)
	case "POSITION":
		if k := positionOf(args); k != nil && (w.to == dSQLServer || w.to == dOracle) && nonEmptyString(args[0]) {
			if f.Name = "CHARINDEX"; w.to == dOracle {
				f.Name, f.Arguments = "INSTR", []ast.Expression{k, args[0]}
			} else {
				f.Arguments = []ast.Expression{args[0], k}
			}
		}
	case "TRIM":
		return w.adaptTrimSide(f)
	case "NEXTVAL", "CURRVAL", "SETVAL":
		if w.from != dPostgres || w.to != dMariaDB || len(args) == 0 || name == "SETVAL" && len(args) != 2 {
			break
		}
		if l, ok := args[0].(*ast.LiteralValue); ok {
			if seq, isString := pathString(l, ok); isString && plainName(seq) {
				args[0] = &ast.Identifier{Name: seq}
				if name == "CURRVAL" {
					f.Name = "LASTVAL"
				}
			}
		}
	}
	return f
}

// plainName reports a name that reads the same with and without delimiters.
func plainName(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '_' && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

func isString(e ast.Expression, want string) bool {
	l, ok := e.(*ast.LiteralValue)
	s, isString := pathString(l, ok)
	return isString && strings.EqualFold(s, want)
}

// countLiteral reports an integer literal without a sign.
func countLiteral(e ast.Expression) bool {
	l, ok := e.(*ast.LiteralValue)
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(fmt.Sprint(l.Value), 10, 31)
	return err == nil && !strings.EqualFold(l.Type, "string")
}

func isNumber(e ast.Expression, want string) bool {
	l, ok := e.(*ast.LiteralValue)
	return ok && fmt.Sprint(l.Value) == want
}

func nonEmptyString(e ast.Expression) bool {
	l, ok := e.(*ast.LiteralValue)
	s, isString := pathString(l, ok)
	return isString && s != ""
}

// positionOf returns s of POSITION(x IN s), or nil.
func positionOf(args []ast.Expression) ast.Expression {
	if len(args) != 2 {
		return nil
	}
	if k, ok := args[1].(*ast.KeywordArgument); ok && k.Keyword == "IN" {
		return k.Value
	}
	return nil
}

// adaptDateDiff writes the argument order and the unit SQL Server reads.
func (w *hazardWalk) adaptDateDiff(f *ast.FunctionCall) ast.Expression {
	if w.to != dSQLServer || w.from == dSQLServer {
		return f
	}
	switch args := f.Arguments; {
	case len(args) == 2 && mysqlFamily(w.from):
		// MySQL: the days from the second date to the first.
		f.Arguments = []ast.Expression{&ast.Identifier{Name: "day"}, args[1], args[0]}
	case len(args) == 2:
		w.refuseGap("DATEDIFF(a, b)", "SQL Server writes DATEDIFF(day, start, end)", f.Pos)
	case len(args) == 3 && w.from == dClickHouse:
		// Both count the unit boundaries crossed. Weeks start on Monday in
		// ClickHouse and on Sunday in SQL Server.
		l, ok := args[0].(*ast.LiteralValue)
		unit, isString := pathString(l, ok)
		switch unit = strings.ToLower(unit); {
		case !isString:
		case unit == "second", unit == "minute", unit == "hour", unit == "day", unit == "month", unit == "quarter", unit == "year":
			f.Arguments[0] = &ast.Identifier{Name: unit}
		default:
			w.refuseGap("dateDiff('"+unit+"', ...)", "SQL Server writes the unit as a bare word and starts weeks on Sunday", f.Pos)
		}
	}
	return f
}

// adaptTrimSide writes TRIM(LEADING | TRAILING ...) for SQL Server before
// 2022, which trims spaces on one side with LTRIM and RTRIM, and gives
// ClickHouse the space it wants written.
func (w *hazardWalk) adaptTrimSide(f *ast.FunctionCall) ast.Expression {
	if w.to != dSQLServer && w.to != dClickHouse || w.from == w.to || len(f.Arguments) != 2 {
		return f
	}
	side, ok1 := f.Arguments[0].(*ast.KeywordArgument)
	from, ok2 := f.Arguments[1].(*ast.KeywordArgument)
	if !ok1 || !ok2 || from.Keyword != "FROM" || side.Keyword == "BOTH" && w.to == dSQLServer {
		return f
	}
	if w.to == dClickHouse {
		if side.Value == nil {
			side.Value = &ast.LiteralValue{Value: " ", Type: "string"}
		}
		return f
	}
	if side.Value != nil && !isString(side.Value, " ") {
		w.refuseGap("TRIM("+side.Keyword+" characters FROM s)", "SQL Server has it from version 2022 only; use PATINDEX and SUBSTRING", f.Pos)
		return f
	}
	name := "LTRIM"
	if side.Keyword == "TRAILING" {
		name = "RTRIM"
	}
	return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{from.Value}, Pos: f.Pos}
}

// gapHome refuses the calls the target does not read.
func (w *hazardWalk) gapHome(f *ast.FunctionCall, name string, pos models.Location) {
	if w.to == dGeneric {
		return
	}
	if h, ok := callHomes()[name]; ok && (h.from == nil || inDialects(h.from, w.from)) && !inDialects(h.in, w.to) &&
		!(w.to == dMariaDB && len(f.Arguments) > 0 && isBareName(f.Arguments[0]) && w.from == dPostgres && strings.HasSuffix(name, "VAL")) {
		w.refuseGap(f.Name+"()", h.hint, pos)
		return
	}
	refuse := func(construct, hint string) { w.refuseGap(construct, hint, pos) }
	switch {
	case w.from == dClickHouse && w.to != dClickHouse && (strings.HasSuffix(f.Name, "State") || strings.HasSuffix(f.Name, "Merge")):
		refuse(f.Name+"()", "aggregate states exist in ClickHouse only; aggregate the values")
	case name == "OVERLAY" && w.to != dPostgres && w.to != dClickHouse:
		refuse("OVERLAY(... PLACING ...)", "use INSERT() in MySQL, STUFF() in SQL Server or SUBSTR() and concatenation")
	case name == "POSITION" && positionOf(f.Arguments) != nil && (w.to == dSQLServer || w.to == dOracle):
		refuse("POSITION(x IN s)", "use CHARINDEX(x, s) in SQL Server or INSTR(s, x) in Oracle, and check an empty x")
	case name == "DATE" && w.from == dSQLite && w.to != dSQLite && (len(f.Arguments) != 1 || w.to == dSQLServer || isString(f.Arguments[0], "now")):
		refuse("date() with modifiers", hintSQLiteDate)
	case name == "DATE" && w.to == dOracle && w.from != dOracle:
		refuse("DATE(x)", "use TRUNC(x) for a date and time, TO_DATE() for text")
	case name == "TRUNC" && w.from == dOracle && w.to == dSQLServer && len(f.Arguments) == 2 && nonEmptyString(f.Arguments[1]):
		refuse("TRUNC(date, format)", "use DATETRUNC() in SQL Server 2022, or DATEADD and DATEDIFF")
	case name == "SYSDATE" && w.to == dOracle && w.from != dOracle:
		refuse("SYSDATE()", "Oracle's SYSDATE has no parentheses and uses the server's time zone")
	case name == "UUID" && len(f.Arguments) == 0 && mysqlFamily(w.from) && (w.to == dOracle || w.to == dSQLServer):
		refuse("UUID()", "use SYS_GUID() in Oracle or NEWID() in SQL Server")
	case name == "JSON_OBJECT" && w.to == dOracle && w.from != dOracle && len(f.Arguments) > 1:
		if _, keyword := f.Arguments[1].(*ast.KeywordArgument); !keyword {
			refuse("JSON_OBJECT(key, value)", "Oracle writes JSON_OBJECT(key VALUE value)")
		}
	case name == "JSON_ARRAYAGG" && len(f.OrderBy) > 0 && (w.to == dMySQL || w.to == dSQLServer || w.to == dClickHouse):
		refuse("JSON_ARRAYAGG(... ORDER BY ...)", "sort the rows where the array is read")
	case (name == "STRING_AGG" || name == "LISTAGG") && f.Distinct && len(f.WithinGroup) > 0 && w.to == dPostgres:
		refuse(name+"(DISTINCT) WITHIN GROUP", "PostgreSQL writes STRING_AGG(DISTINCT x, ',' ORDER BY x)")
	case name == "STRING_AGG" && f.Distinct && (mysqlFamily(w.to) || w.to == dSQLServer || w.to == dOracle):
		refuse("STRING_AGG(DISTINCT)", "aggregate the rows of a SELECT DISTINCT subquery, or use GROUP_CONCAT in MySQL")
	case w.to == dOracle && dottedReserved(f.Name):
		refuse("function "+f.Name, "a part of the name is reserved in Oracle")
	case w.to == dSQLServer:
		w.gapSQLServerCall(f, name, pos)
	}
	if mysqlFamily(w.to) {
		switch name {
		case "DATE_ADD", "DATE_SUB", "ADDDATE", "SUBDATE":
		default:
			for _, a := range f.Arguments {
				if _, ok := a.(*ast.IntervalExpression); ok {
					w.gapInterval(pos)
					break
				}
			}
		}
	}
	if !w.readsTuples() {
		for _, a := range f.Arguments {
			if t, ok := a.(*ast.TupleExpression); ok && len(t.Expressions) > 1 && name != "COUNT" {
				w.refuseGap("row value as an argument", "pass each column on its own", pos)
				break
			}
		}
	}
}

func isBareName(e ast.Expression) bool { _, ok := e.(*ast.Identifier); return ok }

func dottedReserved(name string) bool {
	parts := strings.Split(name, ".")
	for _, p := range parts {
		if len(parts) > 1 && reservedIn(p, dOracle) {
			return true
		}
	}
	return false
}

// readsTuples reports a target where a row is a value.
func (w *hazardWalk) readsTuples() bool {
	return w.to == dPostgres || w.to == dClickHouse || w.to == dSQLite || w.to == dGeneric
}

func (w *hazardWalk) gapInterval(pos models.Location) {
	w.refuseGap("INTERVAL as a value", "MySQL and MariaDB read INTERVAL only next to + or -, or in DATE_ADD and DATE_SUB", pos)
}
