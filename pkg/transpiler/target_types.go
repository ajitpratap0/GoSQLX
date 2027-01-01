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
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Type names only some engines have (#1149). They run after the type rules of
// package rules, so a name found here was not rewritten by them. It is
// respelled where the target stores the same values, and refused elsewhere. A
// name that is not listed is not checked: it may be a user's own type.

// It is built on first use, so that programs that never translate do not hold it.
var typeHomes = sync.OnceValue(func() map[string][]keywords.SQLDialect {
	return map[string][]keywords.SQLDialect{
		"NUMBER": {dOracle}, "VARCHAR2": {dOracle}, "NVARCHAR2": {dOracle}, "NCLOB": {dOracle}, "BFILE": {dOracle},
		"CLOB": {dOracle, dClickHouse}, "RAW": {dOracle}, "LONG RAW": {dOracle}, "ROWID": {dOracle}, "UROWID": {dOracle},
		"BINARY_FLOAT": {dOracle}, "BINARY_DOUBLE": {dOracle}, "TIMESTAMP WITH LOCAL TIME ZONE": {dOracle},

		"TIMESTAMP_NTZ": {}, "TIMESTAMP_LTZ": {}, "TIMESTAMP_TZ": {}, "VARIANT": {}, "OBJECT": {}, "GEOGRAPHY": {},

		"TIMESTAMPTZ": {dPostgres}, "TIMETZ": {dPostgres}, "TIMESTAMP WITHOUT TIME ZONE": {dPostgres},
		"JSONB": {dPostgres}, "BYTEA": {dPostgres}, "BIGSERIAL": {dPostgres}, "SMALLSERIAL": {dPostgres},
		"REGCLASS": {dPostgres}, "REGTYPE": {dPostgres}, "REGPROC": {dPostgres}, "OID": {dPostgres},
		"INET": {dPostgres}, "CIDR": {dPostgres}, "MACADDR": {dPostgres}, "TSVECTOR": {dPostgres}, "TSQUERY": {dPostgres},
		"HSTORE": {dPostgres}, "CITEXT": {dPostgres}, "INT4RANGE": {dPostgres}, "TSTZRANGE": {dPostgres}, "DATERANGE": {dPostgres},
		"UUID":  {dPostgres, dMariaDB, dClickHouse},
		"INET6": {dMariaDB, dClickHouse}, "INET4": {dMariaDB, dClickHouse},

		"TEXT":     {dPostgres, dMySQL, dMariaDB, dSQLServer, dClickHouse},
		"TINYTEXT": {dMySQL, dMariaDB, dClickHouse}, "MEDIUMTEXT": {dMySQL, dMariaDB, dClickHouse}, "LONGTEXT": {dMySQL, dMariaDB, dClickHouse},
		"TINYBLOB": {dMySQL, dMariaDB, dClickHouse}, "MEDIUMBLOB": {dMySQL, dMariaDB, dClickHouse}, "LONGBLOB": {dMySQL, dMariaDB, dClickHouse},
		"BLOB": {dMySQL, dMariaDB, dOracle, dClickHouse},
		"ENUM": {dMySQL, dMariaDB, dClickHouse}, "SET": {dMySQL, dMariaDB, dClickHouse}, "YEAR": {dMySQL, dMariaDB, dClickHouse},
		"MEDIUMINT": {dMySQL, dMariaDB, dClickHouse}, "TINYINT": {dMySQL, dMariaDB, dSQLServer, dClickHouse},
		"FIXED": {dMySQL, dMariaDB, dClickHouse},

		"DATETIME": {dMySQL, dMariaDB, dSQLServer, dClickHouse}, "NVARCHAR": {dMySQL, dMariaDB, dSQLServer, dClickHouse},
		"DATETIME2": {dSQLServer}, "SMALLDATETIME": {dSQLServer}, "DATETIMEOFFSET": {dSQLServer}, "UNIQUEIDENTIFIER": {dSQLServer},
		"SQL_VARIANT": {dSQLServer}, "HIERARCHYID": {dSQLServer}, "IMAGE": {dSQLServer}, "NTEXT": {dSQLServer}, "SMALLMONEY": {dSQLServer},

		"LOWCARDINALITY": {dClickHouse}, "NULLABLE": {dClickHouse}, "FIXEDSTRING": {dClickHouse}, "STRING": {dClickHouse},
		"UINT8": {dClickHouse}, "UINT16": {dClickHouse}, "UINT32": {dClickHouse}, "UINT64": {dClickHouse}, "UINT128": {dClickHouse}, "UINT256": {dClickHouse},
		"INT16": {dClickHouse}, "INT32": {dClickHouse}, "INT64": {dClickHouse}, "INT128": {dClickHouse}, "INT256": {dClickHouse},
		"FLOAT32": {dClickHouse}, "FLOAT64": {dClickHouse}, "DATETIME64": {dClickHouse}, "DATE32": {dClickHouse},
		"IPV4": {dClickHouse}, "IPV6": {dClickHouse}, "ENUM8": {dClickHouse}, "ENUM16": {dClickHouse},
		"MAP": {dClickHouse}, "TUPLE": {dClickHouse}, "NESTED": {dClickHouse},
		"AGGREGATEFUNCTION": {dClickHouse}, "SIMPLEAGGREGATEFUNCTION": {dClickHouse},
	}
})

// typeHints says what to write instead, where the target has more than one
// answer.
// It is built on first use, so that programs that never translate do not hold it.
var typeHints = sync.OnceValue(func() map[string]string {
	return map[string]string{
		"TEXT":       "write VARCHAR2(n) for a column that is compared or indexed, or CLOB",
		"TINYTEXT":   "write VARCHAR2(n), VARCHAR(n) or a large text type",
		"MEDIUMTEXT": "write VARCHAR2(n), VARCHAR(n) or a large text type",
		"LONGTEXT":   "write VARCHAR2(n), VARCHAR(n) or a large text type",
		"UUID":       "store it as CHAR(36) or 16 bytes",
		"ENUM":       "use a character type with a CHECK constraint",
		"BIGSERIAL":  "write a BIGINT identity or AUTO_INCREMENT column",
		"DATETIME":   "write TIMESTAMP with the precision the values need",
		"TIMESTAMPTZ": "the target's TIMESTAMP has a shorter range or no time zone; store UTC in a DATETIME, " +
			"or write the target's type",
	}
})

// mysqlCastTypes is what CAST takes in MySQL; every other name is a syntax
// error there.
//
//	https://dev.mysql.com/doc/refman/8.4/en/cast-functions.html#function_cast
var mysqlCastTypes = strings.Fields(`BINARY CHAR CHARACTER DATE DATETIME DECIMAL DEC DOUBLE FLOAT JSON NCHAR
NATIONAL REAL SIGNED TIME UNSIGNED YEAR POINT LINESTRING POLYGON MULTIPOINT MULTILINESTRING MULTIPOLYGON
GEOMETRYCOLLECTION`)

// typeName splits a type into its upper-cased words and the text in its
// parentheses.
func typeName(t string) (word, arg string) {
	if i := strings.IndexByte(t, '('); i >= 0 {
		if j := strings.LastIndexByte(t, ')'); j > i {
			arg = strings.TrimSpace(t[i+1 : j])
			t = t[:i] + " " + t[j+1:]
		}
	}
	return strings.Join(strings.Fields(strings.ToUpper(t)), " "), arg
}

// unlistedType reports a type of one word, with or without a length, that no
// rule below reads. It does not allocate.
func unlistedType(t string) bool {
	var up [32]byte
	n := 0
	for ; n < len(t) && isNameByte(t[n]); n++ {
		if n == len(up) {
			return false
		}
		c := t[n]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		up[n] = c
	}
	if n == 0 || n < len(t) && (t[n] != '(' || strings.IndexByte(t, ')') != len(t)-1) {
		return false
	}
	if _, listed := typeHomes()[string(up[:n])]; listed {
		return false
	}
	// A word at the end of the parentheses may be Oracle's length unit.
	return n < len(t) && t[len(t)-2]|0x20 < 'a' || n == len(t) && string(up[:n]) != "VARCHAR"
}

// typeUse says where a type stands.
type typeUse int

const (
	typeColumn typeUse = iota
	typeKeyColumn
	typeCast
)

// gapType respells or refuses the type *t for the target.
func (w *hazardWalk) gapType(t *string, use typeUse, pos models.Location) {
	if *t == "" || w.to == dSQLite || w.to == dGeneric {
		return
	}
	if use == typeCast && w.to != dMySQL && unlistedType(*t) {
		return // most types
	}
	refuse := func(hint string) { w.refuseGap("type "+strings.TrimSpace(*t), hint, pos) }
	// [int] and dbo.[name] are SQL Server's quoted names, int[] an array.
	if s := strings.TrimSpace(*t); strings.HasSuffix(s, "]") && strings.IndexByte(s, '[') > 0 && !strings.Contains(s, ".[") {
		if w.to != dPostgres {
			refuse("the target has no such array type; use its JSON or collection types")
		}
		return
	}
	word, arg := typeName(*t)
	if w.from == dOracle && oracleLengthUnit(*t) {
		if out, ok := w.respellLengthUnit(word, arg, use); ok {
			*t = out
		} else if w.to != dPostgres { // checkPostgresColumnType refuses it
			refuse("the unit is Oracle's; write CHAR(n) with n in characters")
		}
		return
	}
	if strings.HasSuffix(word, " UNSIGNED") && !mysqlFamily(w.to) && w.to != dClickHouse {
		refuse("use the next wider integer type and a CHECK (column >= 0)")
		return
	}
	first, _, _ := strings.Cut(word, " ")
	homes, listed := typeHomes()[word]
	if !listed {
		homes, listed = typeHomes()[first]
	}
	if listed && !slices.Contains(homes, w.to) || word == "VARCHAR" && arg == "" {
		if out, ok := w.respellType(word, arg, use); ok {
			*t = out
		} else if listed {
			hint := typeHints()[first]
			if hint == "" {
				hint = "use the target's type for these values"
			}
			refuse(hint)
			return
		} else if w.to == dOracle || mysqlFamily(w.to) || w.to == dSQLServer {
			refuse("give the length: VARCHAR(n)")
			return
		}
	}
	if use == typeCast && w.to == dMySQL {
		word, _ = typeName(*t)
		if first, _, _ = strings.Cut(word, " "); !slices.Contains(mysqlCastTypes, first) {
			refuse("MySQL casts to CHAR, SIGNED, UNSIGNED, DECIMAL, DOUBLE, DATE, DATETIME, TIME and JSON only")
		}
	}
}

// respellLengthUnit writes an Oracle character type that names its length unit,
// as in VARCHAR2(20 BYTE). A column of n characters holds every value of n
// bytes, so the variable-length types only lose the unit. CHAR(n BYTE) is
// padded to n bytes, which only the CHAR of SQL Server is too; its NCHAR
// counts characters.
func (w *hazardWalk) respellLengthUnit(word, arg string, use typeUse) (string, bool) {
	fields := strings.Fields(arg)
	switch size := "(" + fields[0] + ")"; {
	case word != "CHAR" && word != "NCHAR":
		return w.respellType("VARCHAR2", arg, use)
	case strings.EqualFold(fields[1], "BYTE"):
		return w.perTarget("", "", "CHAR"+size, "", "")
	default:
		return w.perTarget("CHAR"+size, "CHAR"+size, "NCHAR"+size, "", "CHAR"+size)
	}
}

// perTarget picks the spelling of the target; "" when it has none.
func (w *hazardWalk) perTarget(mysql, postgres, sqlServer, oracle, clickHouse string) (string, bool) {
	out := ""
	switch w.to {
	case dMySQL, dMariaDB:
		out = mysql
	case dPostgres:
		out = postgres
	case dSQLServer:
		out = sqlServer
	case dOracle:
		out = oracle
	case dClickHouse:
		out = clickHouse
	}
	return out, out != ""
}

// respellType writes a type under the target's name where both hold the same
// values.
func (w *hazardWalk) respellType(word, arg string, use typeUse) (string, bool) {
	args := func(name string) string {
		if arg == "" {
			return name
		}
		return name + "(" + arg + ")"
	}
	switch word {
	case "NUMBER":
		p, s, ok := precisionScale(arg)
		if !ok || w.to == dMySQL && (p > 65 || s > 30) || w.to == dMariaDB && (p > 65 || s > 38) || w.to == dSQLServer && p > 38 {
			return "", false
		}
		return w.perTarget(args("DECIMAL"), args("NUMERIC"), args("DECIMAL"), "", args("Decimal"))
	case "FIXED":
		d := args("DECIMAL")
		return w.perTarget("", d, d, d, "")
	case "VARCHAR2", "NVARCHAR2":
		// The unit is BYTE or CHAR; n characters hold n bytes too.
		n, err := strconv.Atoi(strings.TrimSpace(strings.Split(arg+" ", " ")[0]))
		if err != nil {
			return "", false
		}
		size := "(" + strconv.Itoa(n) + ")"
		if use == typeCast && w.to == dMySQL {
			return "CHAR" + size, true
		}
		server := "NVARCHAR" + size
		if n > 4000 {
			server = "NVARCHAR(MAX)"
		}
		return w.perTarget("VARCHAR"+size, "VARCHAR"+size, server, "", "VARCHAR"+size)
	case "NVARCHAR":
		if n, err := strconv.Atoi(arg); err == nil && n <= 2000 {
			return w.perTarget("", "VARCHAR("+arg+")", "", "NVARCHAR2("+arg+")", "")
		}
	case "CLOB", "NCLOB":
		if use == typeColumn {
			return w.perTarget("LONGTEXT", "TEXT", "NVARCHAR(MAX)", "", "String")
		}
	case "BLOB":
		if use == typeColumn && w.from == dOracle {
			return w.perTarget("", "BYTEA", "VARBINARY(MAX)", "", "")
		}
	case "RAW":
		if arg != "" && use != typeCast {
			return w.perTarget("VARBINARY("+arg+")", "", "VARBINARY("+arg+")", "", "")
		}
	case "BINARY_FLOAT":
		return w.perTarget("FLOAT", "REAL", "REAL", "", "Float32")
	case "BINARY_DOUBLE":
		return w.perTarget("DOUBLE", "DOUBLE PRECISION", "FLOAT(53)", "", "Float64")
	case "VARCHAR":
		// Without a length: as long as the text (Snowflake, PostgreSQL). SQL
		// Server reads one character in a column and 30 in a cast.
		if use == typeCast {
			return w.perTarget("", "VARCHAR", "NVARCHAR(MAX)", "", "String")
		}
		if use == typeColumn {
			return w.perTarget("LONGTEXT", "VARCHAR", "NVARCHAR(MAX)", "", "String")
		}
		return w.perTarget("", "VARCHAR", "", "", "String")
	case "TINYINT":
		return w.perTarget("", "SMALLINT", "", "NUMBER(3)", "")
	case "MEDIUMINT":
		return w.perTarget("", "INTEGER", "INT", "NUMBER(7)", "")
	case "JSONB":
		if use != typeCast || w.to == dMySQL {
			return w.perTarget("JSON", "", "", "", "")
		}
	case "UUID":
		return w.perTarget("", "", "UNIQUEIDENTIFIER", "", "")
	case "DATETIME":
		if mysqlFamily(w.from) && use != typeCast {
			p := "TIMESTAMP(0)"
			if arg != "" {
				p = "TIMESTAMP(" + arg + ")"
			}
			return w.perTarget("", p, "", p, "")
		}
	case "TIMESTAMP WITHOUT TIME ZONE":
		if arg == "" {
			arg = "6"
		}
		return w.perTarget(args("DATETIME"), "", args("DATETIME2"), args("TIMESTAMP"), "")
	case "TIMESTAMPTZ":
		// Both hold a point in time and show it in the session's time zone.
		if w.from == dPostgres && use != typeCast {
			if arg == "" {
				arg = "6"
			}
			return w.perTarget("", "", "", args("TIMESTAMP")+" WITH LOCAL TIME ZONE", "")
		}
	case "TIMESTAMP_NTZ", "TIMESTAMP_TZ", "TIMESTAMP_LTZ":
		return w.snowflakeTimestamp(word, arg, use)
	}
	return "", false
}

// snowflakeTimestamp spells Snowflake's timestamp types, which keep nine
// fractional digits unless told otherwise.
func (w *hazardWalk) snowflakeTimestamp(word, arg string, use typeUse) (string, bool) {
	if arg == "" {
		arg = "9"
	}
	p, err := strconv.Atoi(arg)
	if err != nil || use == typeCast {
		return "", false
	}
	oracle := "TIMESTAMP(" + arg + ")"
	switch word {
	case "TIMESTAMP_TZ":
		return w.perTarget("", "", "", oracle+" WITH TIME ZONE", "")
	case "TIMESTAMP_LTZ":
		postgres := ""
		if p <= 6 {
			postgres = "TIMESTAMPTZ(" + arg + ")"
		}
		return w.perTarget("", postgres, "", oracle+" WITH LOCAL TIME ZONE", "")
	}
	if p > 6 {
		return w.perTarget("", "", "", oracle, "DateTime64("+arg+")")
	}
	return w.perTarget("DATETIME("+arg+")", "TIMESTAMP("+arg+")", "", oracle, "DateTime64("+arg+")")
}

// precisionScale reads "p" or "p,s" with 0 <= s <= p.
func precisionScale(arg string) (p, s int, ok bool) {
	ps, ss, two := strings.Cut(arg, ",")
	p, err := strconv.Atoi(strings.TrimSpace(ps))
	if err != nil {
		return 0, 0, false
	}
	if two {
		if s, err = strconv.Atoi(strings.TrimSpace(ss)); err != nil {
			return 0, 0, false
		}
	}
	return p, s, s >= 0 && s <= p
}

// gapColumnTypes checks the column types of CREATE TABLE.
func (w *hazardWalk) gapColumnTypes(s *ast.CreateTableStatement, pos models.Location) {
	for i := range s.Columns {
		c := &s.Columns[i]
		if unlistedType(c.Type) {
			continue
		}
		use := typeColumn
		for j := range c.Constraints {
			if k := strings.ToUpper(c.Constraints[j].Type); strings.HasPrefix(k, "PRIMARY") || strings.HasPrefix(k, "UNIQUE") ||
				c.Constraints[j].References != nil {
				use = typeKeyColumn
			}
		}
		for j := range s.Constraints {
			if slices.ContainsFunc(s.Constraints[j].Columns, func(n string) bool { return strings.EqualFold(n, c.Name) }) {
				use = typeKeyColumn
			}
		}
		w.gapType(&c.Type, use, pos)
	}
}
