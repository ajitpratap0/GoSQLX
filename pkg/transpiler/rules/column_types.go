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

package rules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Column types the target does not have, or holds fewer digits of, and the
// defaults that must follow the type.

// eachColumn calls f for the columns that CREATE TABLE and ALTER TABLE define.
func eachColumn(stmt ast.Statement, f func(*ast.ColumnDef)) {
	switch s := stmt.(type) {
	case *ast.CreateTableStatement:
		if s == nil {
			return
		}
		for i := range s.Columns {
			f(&s.Columns[i])
		}
	case *ast.AlterStatement:
		if s == nil {
			return
		}
		ops := s.Operations
		if len(ops) == 0 && s.Operation != nil {
			ops = []ast.AlterOperation{s.Operation}
		}
		for _, o := range ops {
			op, ok := o.(*ast.AlterTableOperation)
			if !ok || op == nil {
				continue
			}
			if len(op.ColumnDefs) == 0 && op.ColumnDef != nil {
				f(op.ColumnDef)
			}
			for _, d := range op.ColumnDefs {
				if d != nil {
					f(d)
				}
			}
		}
	}
}

// targetType returns the target's spelling of a type it lacks or reads with
// fewer digits, or "" to leave the type alone. cast says that it is the type of
// a CAST.
func targetType(typ, word, arg string, from, to keywords.SQLDialect, cast bool) (string, error) {
	server, oracle := to == keywords.DialectSQLServer, to == keywords.DialectOracle
	switch word {
	case "BOOLEAN", "BOOL":
		switch {
		case from == keywords.DialectClickHouse:
			// columnTypeSteps maps it.
		case server:
			return "BIT", nil
		case oracle && cast:
			return "", typeError(typ, to, "Oracle has no boolean cast before 23ai", "compare the value instead, as in CASE WHEN x <> 0 THEN 1 ELSE 0 END")
		case oracle:
			return "NUMBER(1)", nil
		}
	case "BIGINT", "INT8":
		switch {
		case from == keywords.DialectClickHouse:
			// Its Int8 has one byte.
		case oracle:
			return "NUMBER(19)", nil
		case word == "INT8" && (server || to == keywords.DialectClickHouse):
			return "BIGINT", nil
		}
	case "INT4", "INT2":
		if server || oracle || to == keywords.DialectClickHouse {
			if word == "INT4" {
				return "INT", nil
			}
			return "SMALLINT", nil
		}
	case "MONEY", "SMALLMONEY":
		// SQL Server keeps four decimals, PostgreSQL those of lc_monetary,
		// two almost everywhere.
		switch {
		case from == keywords.DialectSQLServer && to != keywords.DialectSQLite:
			if word == "SMALLMONEY" {
				return "DECIMAL(10,4)", nil
			}
			return "DECIMAL(19,4)", nil
		case from == keywords.DialectPostgreSQL && !server && to != keywords.DialectSQLite:
			return "DECIMAL(19,2)", nil
		}
	case "DATETIME", "DATETIME2", "SMALLDATETIME":
		if from == keywords.DialectSQLServer {
			return sqlServerDateTime(word, arg, to), nil
		}
	case "TIMESTAMP":
		// MySQL's and ClickHouse's TIMESTAMP keep no fraction, start in 1970 and
		// move with the session's time zone. mysqlCastStep maps MySQL's casts.
		if cast || from != keywords.DialectPostgreSQL && from != keywords.DialectOracle {
			return "", nil
		}
		switch {
		case mysqlFamily(to):
			return "DATETIME(" + strconv.Itoa(fraction(arg, 6)) + ")", nil
		case to == keywords.DialectClickHouse && arg == "":
			return "DateTime64(6)", nil
		}
	}
	return "", nil
}

// sqlServerDateTime spells SQL Server's date and time types. The digits of the
// second are written where the target keeps fewer without them.
func sqlServerDateTime(word, arg string, to keywords.SQLDialect) string {
	digits := 3 // .000, .003 and .007
	switch word {
	case "DATETIME2":
		digits = 7
		if n, err := strconv.Atoi(arg); err == nil {
			digits = n
		}
	case "SMALLDATETIME":
		digits = 0
	}
	size := "(" + strconv.Itoa(digits) + ")"
	switch to {
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		if digits == 0 {
			return "DATETIME"
		}
		return "DATETIME(" + strconv.Itoa(min(digits, 6)) + ")"
	case keywords.DialectOracle:
		if digits > 6 { // the default
			return "TIMESTAMP" + size
		}
		return "TIMESTAMP"
	case keywords.DialectPostgreSQL:
		return "TIMESTAMP"
	case keywords.DialectSnowflake:
		return "TIMESTAMP_NTZ"
	case keywords.DialectSQLite:
		return "DATETIME"
	case keywords.DialectClickHouse:
		return "DateTime64" + size
	}
	return ""
}

// fraction reads the digits of a second MySQL keeps for a precision, at most 6.
func fraction(arg string, unset int) int {
	n, err := strconv.Atoi(arg)
	if err != nil {
		n = unset
	}
	return min(n, 6)
}

// serialColumn writes a PostgreSQL SERIAL column as an identity column of SQL
// Server, Snowflake, Redshift or Oracle.
//
// PostgreSQL: id SERIAL PRIMARY KEY
// SQL Server: id INT IDENTITY(1,1) PRIMARY KEY
func serialColumn(col *ast.ColumnDef, from, to keywords.SQLDialect) error {
	switch to {
	case keywords.DialectSQLServer, keywords.DialectSnowflake, keywords.DialectRedshift, keywords.DialectOracle:
	case keywords.DialectPostgreSQL, keywords.DialectSQLite:
		if mysqlFamily(from) && strings.EqualFold(strings.TrimSpace(col.Type), "SERIAL") {
			mysqlSerial(col)
		}
		return nil
	default:
		return nil
	}
	typ, number := "INT", "NUMBER(10)"
	switch strings.ToUpper(strings.TrimSpace(col.Type)) {
	case "SERIAL", "SERIAL4":
		if mysqlFamily(from) {
			return typeError(col.Type, to, "it stands for BIGINT UNSIGNED NOT NULL AUTO_INCREMENT UNIQUE", "write BIGINT NOT NULL AUTO_INCREMENT UNIQUE, which holds the keys up to 2^63 - 1")
		}
	case "BIGSERIAL", "SERIAL8":
		typ, number = "BIGINT", "NUMBER(19)"
	case "SMALLSERIAL", "SERIAL2":
		typ, number = "SMALLINT", "NUMBER(5)"
	default:
		return nil
	}
	identity := ast.ColumnConstraint{Type: "IDENTITY", Args: "(1,1)"}
	switch to {
	case keywords.DialectRedshift:
		if typ == "SMALLINT" { // an identity is INT or BIGINT
			typ = "INT"
		}
		identity.Type = "GENERATED BY DEFAULT AS IDENTITY"
	case keywords.DialectOracle:
		typ, identity = number, ast.ColumnConstraint{Type: "GENERATED BY DEFAULT AS IDENTITY"}
	}
	col.Type = typ
	col.Constraints = append([]ast.ColumnConstraint{identity}, col.Constraints...)
	return nil
}

// mysqlSerial writes out MySQL's SERIAL, for AutoIncrementTo to translate. It
// is wider than PostgreSQL's type of that name, and unique.
//
//	https://dev.mysql.com/doc/refman/8.4/en/numeric-type-syntax.html
func mysqlSerial(col *ast.ColumnDef) {
	col.Type = "BIGINT"
	unique := false
	for i := range col.Constraints {
		unique = unique || strings.EqualFold(col.Constraints[i].Type, "UNIQUE") || strings.EqualFold(col.Constraints[i].Type, "PRIMARY KEY")
	}
	col.Constraints = append([]ast.ColumnConstraint{{Type: "AUTO_INCREMENT", AutoIncrement: true}}, col.Constraints...)
	if !unique {
		col.Constraints = append(col.Constraints, ast.ColumnConstraint{Type: "UNIQUE"})
	}
}

// columnDefaults returns the rewrite of column defaults that do not fit the
// type the column has in the target: 0 and 1 of a BOOLEAN, which PostgreSQL
// does not read as numbers, and the current time of a MySQL DATETIME(n), whose
// precision must be the column's. It runs after the types are translated.
//
// MySQL:      ok TINYINT(1) DEFAULT 1
// PostgreSQL: ok BOOLEAN DEFAULT TRUE
func columnDefaults(from, to keywords.SQLDialect) func(ast.Statement) error {
	var fix func(col *ast.ColumnDef, def ast.Expression) ast.Expression
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectSnowflake, keywords.DialectBigQuery:
		fix = booleanDefault
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		fix = fractionDefault
	default:
		return nil
	}
	if from == to || mysqlFamily(from) && mysqlFamily(to) {
		return nil
	}
	return func(stmt ast.Statement) error {
		eachColumn(stmt, func(col *ast.ColumnDef) {
			for i := range col.Constraints {
				if d := col.Constraints[i].Default; d != nil {
					col.Constraints[i].Default = fix(col, d)
				}
			}
		})
		return nil
	}
}

func booleanDefault(col *ast.ColumnDef, def ast.Expression) ast.Expression {
	if !strings.EqualFold(col.Type, "BOOLEAN") && !strings.EqualFold(col.Type, "BOOL") {
		return def
	}
	lit, ok := unparen(def).(*ast.LiteralValue)
	if !ok || lit == nil {
		return def
	}
	switch fmt.Sprint(lit.Value) {
	case "0":
		return &ast.LiteralValue{Value: "FALSE", Type: "bool"}
	case "1":
		return &ast.LiteralValue{Value: "TRUE", Type: "bool"}
	}
	return def
}

func fractionDefault(col *ast.ColumnDef, def ast.Expression) ast.Expression {
	base, digits, ok := splitType(col.Type)
	if !ok || digits == "" || !strings.EqualFold(base, "DATETIME") {
		return def
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return def
	}
	switch d := unparen(def).(type) {
	case *ast.Identifier:
		if d == nil || d.Quotes != 0 || d.QuoteStyle != 0 || d.Table != "" || !currentTimeName(d.Name) {
			return def
		}
	case *ast.FunctionCall:
		if d == nil || d.NameQuote != 0 || !currentTimeName(d.Name) {
			return def
		}
	default:
		return def
	}
	return &ast.FunctionCall{Name: "CURRENT_TIMESTAMP", Arguments: []ast.Expression{intLit(n)}}
}

func currentTimeName(name string) bool {
	switch strings.ToUpper(name) {
	case "CURRENT_TIMESTAMP", "NOW", "LOCALTIMESTAMP", "LOCALTIME":
		return true
	}
	return false
}
