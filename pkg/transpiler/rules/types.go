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
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// typeFamily indexes the per-target spellings in typeEmit.
type typeFamily int

const (
	famPostgres typeFamily = iota
	famMySQL
	famSQLite
	famSQLServer
	famOracle
	famSnowflake
	numTypeFamilies
)

func familyOf(d keywords.SQLDialect) (typeFamily, bool) {
	switch d {
	case keywords.DialectPostgreSQL:
		return famPostgres, true
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		return famMySQL, true
	case keywords.DialectSQLite:
		return famSQLite, true
	case keywords.DialectSQLServer:
		return famSQLServer, true
	case keywords.DialectOracle:
		return famOracle, true
	case keywords.DialectSnowflake:
		return famSnowflake, true
	}
	return 0, false
}

// typeEmit returns, for a canonical type, its spelling per target dialect in
// typeFamily order: PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, Oracle,
// Snowflake. "%s" is replaced by the length argument of the source type.
// Only types with one faithful spelling per target are listed; a type missing
// here (no spellings) or an empty cell is left as written. The type tables
// of this file are switches rather than maps so that they add no heap the
// garbage collector must mark.
//
// SQLite stores every integer in 8 signed bytes, so all integer widths map to
// INTEGER; UInt64 values above 2^63-1 are not representable there.
func typeEmit(canon string) [numTypeFamilies]string {
	// Each row: PostgreSQL, MySQL, SQLite, SQL Server, Oracle, Snowflake.
	switch canon {
	case "int1":
		return [numTypeFamilies]string{"SMALLINT", "TINYINT", "INTEGER", "SMALLINT", "NUMBER(3)", "SMALLINT"}
	case "int2":
		return [numTypeFamilies]string{"SMALLINT", "SMALLINT", "INTEGER", "SMALLINT", "NUMBER(5)", "SMALLINT"}
	case "int4":
		return [numTypeFamilies]string{"INTEGER", "INT", "INTEGER", "INT", "NUMBER(10)", "INTEGER"}
	case "int8":
		return [numTypeFamilies]string{"BIGINT", "BIGINT", "INTEGER", "BIGINT", "NUMBER(19)", "BIGINT"}
	case "uint1":
		return [numTypeFamilies]string{"SMALLINT", "TINYINT UNSIGNED", "INTEGER", "TINYINT", "NUMBER(3)", "SMALLINT"}
	case "uint2":
		return [numTypeFamilies]string{"INTEGER", "SMALLINT UNSIGNED", "INTEGER", "INT", "NUMBER(5)", "INTEGER"}
	case "uint4":
		return [numTypeFamilies]string{"BIGINT", "INT UNSIGNED", "INTEGER", "BIGINT", "NUMBER(10)", "BIGINT"}
	case "uint8":
		return [numTypeFamilies]string{"NUMERIC(20,0)", "BIGINT UNSIGNED", "INTEGER", "DECIMAL(20,0)", "NUMBER(20)", "NUMBER(20,0)"}
	case "float4":
		return [numTypeFamilies]string{"REAL", "FLOAT", "REAL", "REAL", "BINARY_FLOAT", "FLOAT"}
	case "float8":
		return [numTypeFamilies]string{"DOUBLE PRECISION", "DOUBLE", "REAL", "FLOAT", "BINARY_DOUBLE", "DOUBLE"}
	case "text":
		return [numTypeFamilies]string{"TEXT", "LONGTEXT", "TEXT", "NVARCHAR(MAX)", "CLOB", "VARCHAR"}
	case "varchar":
		return [numTypeFamilies]string{"VARCHAR(%s)", "VARCHAR(%s)", "VARCHAR(%s)", "", "VARCHAR2(%s)", "VARCHAR(%s)"}
	case "nvarchar":
		return [numTypeFamilies]string{"VARCHAR(%s)", "VARCHAR(%s)", "VARCHAR(%s)", "", "NVARCHAR2(%s)", "VARCHAR(%s)"}
	case "char":
		return [numTypeFamilies]string{"CHAR(%s)", "CHAR(%s)", "CHAR(%s)", "", "CHAR(%s)", "CHAR(%s)"}
	case "nchar":
		return [numTypeFamilies]string{"CHAR(%s)", "CHAR(%s)", "CHAR(%s)", "", "NCHAR(%s)", "CHAR(%s)"}
	case "datetime":
		return [numTypeFamilies]string{"TIMESTAMP", "DATETIME", "DATETIME", "DATETIME2", "TIMESTAMP", "TIMESTAMP_NTZ"}
	case "date":
		return [numTypeFamilies]string{"DATE", "DATE", "DATE", "DATE", "DATE", "DATE"}
	case "uuid":
		return [numTypeFamilies]string{"UUID", "CHAR(36)", "TEXT", "UNIQUEIDENTIFIER", "CHAR(36)", "VARCHAR(36)"}
	case "bool":
		return [numTypeFamilies]string{"BOOLEAN", "BOOLEAN", "INTEGER", "BIT", "NUMBER(1)", "BOOLEAN"}
	}
	return [numTypeFamilies]string{}
}

// sourceType maps a source type to its canonical name; arg is the text inside
// the parentheses, "" when none.
type sourceType func(base, arg string) (canon string, ok bool)

func clickHouseType(base, arg string) (string, bool) {
	// ClickHouse type names are case-sensitive, but a differently cased
	// spelling is still this type for the purpose of reading a dump.
	switch strings.ToLower(base) {
	case "int8":
		return "int1", arg == ""
	case "int16":
		return "int2", arg == ""
	case "int32":
		return "int4", arg == ""
	case "int64":
		return "int8", arg == ""
	case "uint8":
		return "uint1", arg == ""
	case "uint16":
		return "uint2", arg == ""
	case "uint32":
		return "uint4", arg == ""
	case "uint64":
		return "uint8", arg == ""
	case "float32":
		return "float4", arg == ""
	case "float64":
		return "float8", arg == ""
	case "string":
		return "text", arg == ""
	case "datetime":
		return "datetime", arg == ""
	case "date":
		return "date", arg == ""
	case "uuid":
		return "uuid", arg == ""
	case "bool":
		return "bool", arg == ""
	}
	return "", false
}

func sqlServerType(base, arg string) (string, bool) {
	switch strings.ToLower(base) {
	case "nvarchar":
		if strings.EqualFold(arg, "max") {
			return "text", true
		}
		return "nvarchar", arg != ""
	case "varchar":
		if strings.EqualFold(arg, "max") {
			return "text", true
		}
		return "", false
	case "nchar":
		return "nchar", arg != ""
	case "bit":
		return "bool", arg == ""
	case "tinyint":
		return "uint1", arg == ""
	case "datetime", "datetime2", "smalldatetime":
		return "datetime", true
	case "uniqueidentifier":
		return "uuid", arg == ""
	}
	return "", false
}

// splitType splits "Name(args)" into the name and the text inside the
// outermost parentheses. ok is false when the parentheses are unbalanced or
// text follows them.
func splitType(t string) (base, arg string, ok bool) {
	t = strings.TrimSpace(t)
	i := strings.IndexByte(t, '(')
	if i < 0 {
		return t, "", t != ""
	}
	if !strings.HasSuffix(t, ")") {
		return "", "", false
	}
	return strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+1 : len(t)-1]), true
}

// mapType rewrites one type name from the source to the target dialect, or
// reports false when it has no unambiguous equivalent.
func mapType(src sourceType, unwrap bool, fam typeFamily, t string) (string, bool) {
	base, arg, ok := splitType(t)
	if !ok {
		return "", false
	}
	if unwrap {
		// ClickHouse wrappers: the target column is nullable by default and
		// has no low-cardinality dictionary encoding to ask for.
		switch strings.ToLower(base) {
		case "nullable", "lowcardinality":
			return mapType(src, unwrap, fam, arg)
		}
	}
	canon, ok := src(base, arg)
	if !ok {
		return "", false
	}
	emit := typeEmit(canon)[fam]
	if emit == "" {
		return "", false
	}
	if strings.Contains(emit, "%s") {
		return strings.Replace(emit, "%s", arg, 1), true
	}
	return emit, true
}

// MapColumnTypes returns a rule that rewrites column types of CREATE TABLE and
// CAST targets whose spelling belongs to the source dialect (ClickHouse UInt64,
// String, Nullable(T); SQL Server NVARCHAR(n), NVARCHAR(MAX), BIT, DATETIME2,
// UNIQUEIDENTIFIER) to the target's equivalent. It does nothing for other
// sources and for targets without a mapping table, and leaves any type it
// cannot map exactly as written.
//
// ClickHouse: CREATE TABLE t (a UInt64, b String)
// PostgreSQL: CREATE TABLE t (a NUMERIC(20,0), b TEXT)
func MapColumnTypes(from, to keywords.SQLDialect) func(ast.Statement) error {
	s, ok := columnTypeSteps(from, to)
	if !ok {
		return nil
	}
	return func(stmt ast.Statement) error {
		if err := s.create(stmt); err != nil {
			return err
		}
		return s.cast.rule(stmt)
	}
}

// typeSteps holds the two halves of MapColumnTypes: the CREATE TABLE columns
// (found by statement type, no traversal) and the CAST targets (a gated step).
type typeSteps struct {
	create func(ast.Statement) error
	cast   step
}

func columnTypeSteps(from, to keywords.SQLDialect) (typeSteps, bool) {
	fam, ok := familyOf(to)
	var src sourceType
	unwrap := false
	switch from {
	case keywords.DialectClickHouse:
		src, unwrap = clickHouseType, true
	case keywords.DialectSQLServer:
		src = sqlServerType
	}
	if !ok || src == nil {
		return typeSteps{}, false
	}
	return typeSteps{
		create: func(stmt ast.Statement) error {
			if ct, isCreate := stmt.(*ast.CreateTableStatement); isCreate && ct != nil {
				for i := range ct.Columns {
					if t, mapped := mapType(src, unwrap, fam, ct.Columns[i].Type); mapped {
						ct.Columns[i].Type = t
					}
				}
			}
			return nil
		},
		cast: exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
			if c, isCast := e.(*ast.CastExpression); isCast && c != nil && !c.TypeAsString {
				if t, mapped := mapType(src, unwrap, fam, c.Type); mapped {
					c.Type = t
				}
			}
			return e, nil
		}),
	}, true
}

func isCast(n ast.Node) bool {
	c, ok := n.(*ast.CastExpression)
	return ok && c != nil
}

// isMySQLIntegerWidthType reports whether upper is one of the MySQL integer
// types that carry a display width (INT(11), TINYINT(1)). PostgreSQL, SQL
// Server and Oracle reject the width; it has no effect on the stored value in
// MySQL either.
func isMySQLIntegerWidthType(upper string) bool {
	switch upper {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT":
		return true
	}
	return false
}

// StripMySQLDisplayWidth removes the display width from MySQL / MariaDB integer
// column types for targets that reject it, and spells MySQL's boolean
// TINYINT(1) as BIT for SQL Server and NUMBER(1) for Oracle. Types with a modifier (INT(11) UNSIGNED)
// are left as written.
//
// MySQL:      CREATE TABLE t (n INT(11), f TINYINT(1))
// SQL Server: CREATE TABLE t (n INT, f BIT)
func StripMySQLDisplayWidth(to keywords.SQLDialect) func(ast.Statement) error {
	switch to {
	case keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSnowflake:
	default:
		return nil
	}
	return func(stmt ast.Statement) error {
		ct, ok := stmt.(*ast.CreateTableStatement)
		if !ok || ct == nil {
			return nil
		}
		for i := range ct.Columns {
			col := &ct.Columns[i]
			base, arg, ok := splitType(col.Type)
			if !ok || arg == "" {
				continue
			}
			upper := strings.ToUpper(base)
			if !isMySQLIntegerWidthType(upper) {
				continue
			}
			if _, err := strconv.Atoi(arg); err != nil {
				continue
			}
			switch {
			case upper == "TINYINT" && arg == "1" && to == keywords.DialectSQLServer:
				col.Type = "BIT"
			case upper == "TINYINT" && arg == "1" && to == keywords.DialectOracle:
				col.Type = "NUMBER(1)"
			case to == keywords.DialectOracle && upper != "INT" && upper != "INTEGER" && upper != "SMALLINT":
				// Oracle has no TINYINT, MEDIUMINT or BIGINT to strip the width from.
			default:
				col.Type = base
			}
		}
		return nil
	}
}
