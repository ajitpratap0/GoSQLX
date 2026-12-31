// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Column types and CAST targets for BigQuery, Redshift and Snowflake. Each
// has its own short list of type names:
//
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/data-types
//	https://docs.aws.amazon.com/redshift/latest/dg/c_Supported_data_types.html
//	https://docs.aws.amazon.com/redshift/latest/dg/c_unsupported-postgresql-datatypes.html
//	https://docs.snowflake.com/en/sql-reference/intro-summary-data-types
//	https://docs.snowflake.com/en/sql-reference/data-types-unsupported
//
// A type of the source that is not on the target's list is written as the
// target type that holds all its values, or refused. A name neither side has
// is copied: it may be a user's own type.

func isWarehouse(d keywords.SQLDialect) bool {
	return d == keywords.DialectBigQuery || d == keywords.DialectRedshift || d == keywords.DialectSnowflake
}

// typeKind is a type by the values it holds.
type typeKind uint8

const (
	kindUnknown typeKind = iota
	kindInt              // size in bits
	kindBool
	kindDecimal // args "(p,s)"
	kindFloat   // size in bits
	kindChar    // args is the length
	kindVarchar // args is the length; "" is any length
	kindBytes   // args is the length; "" is any length
	kindDate
	kindTime
	kindTimeTZ
	kindDateTime  // wall clock
	kindTimestamp // a point in time
	kindJSON
	kindUUID
	kindRefused // hint says what to write
)

type warehouseKind struct {
	kind typeKind
	size int
	args string
	hint string
}

// warehouseType returns the spelling of typ in to, a warehouse.
func warehouseType(typ string, from, to keywords.SQLDialect, cast bool) (string, error) {
	name := strings.TrimSpace(typ)
	if from == keywords.DialectSQLServer && strings.HasPrefix(name, "[") {
		name = strings.Replace(strings.Replace(name, "[", "", 1), "]", "", 1)
	}
	if from == keywords.DialectClickHouse {
		name = UnwrapClickHouse(name)
	}
	k := warehouseKindOf(name, from, cast)
	if k.kind == kindUnknown {
		return typ, nil
	}
	if cast && k.kind == kindJSON {
		// The target would keep the text as one JSON string.
		hint := "write PARSE_JSON(x) for a text value"
		if to == keywords.DialectRedshift {
			hint = "write JSON_PARSE(x) for a text value"
		}
		return "", typeError(typ, to, "a cast does not read text as JSON there", hint)
	}
	if cast && k.kind == kindUUID && to == keywords.DialectBigQuery {
		return "STRING", nil
	}
	if k.kind == kindRefused {
		return "", typeError(typ, to, "the target has no such type", k.hint)
	}
	var out, hint string
	switch to {
	case keywords.DialectBigQuery:
		out, hint = k.bigQuery()
	case keywords.DialectRedshift:
		out, hint = k.redshift()
	default:
		out, hint = k.snowflake()
	}
	if out == "" {
		return "", typeError(typ, to, "the target has no such type", hint)
	}
	if strings.EqualFold(out, name) {
		return name, nil // keep the case the source used
	}
	return out, nil
}

// UnwrapClickHouse drops Nullable and LowCardinality: a column of the target
// takes NULL by default and has no dictionary encoding to ask for.
func UnwrapClickHouse(t string) string {
	for {
		i := strings.IndexByte(t, '(')
		if i < 0 || !strings.HasSuffix(t, ")") ||
			!strings.EqualFold(t[:i], "Nullable") && !strings.EqualFold(t[:i], "LowCardinality") {
			return t
		}
		t = strings.TrimSpace(t[i+1 : len(t)-1])
	}
}

func refusedKind(hint string) warehouseKind { return warehouseKind{kind: kindRefused, hint: hint} }

// warehouseKindOf reads a type of the dialect from.
func warehouseKindOf(typ string, from keywords.SQLDialect, cast bool) warehouseKind {
	if strings.HasSuffix(typ, "]") {
		return refusedKind("use the target's array or JSON type")
	}
	word, arg, ok := typeWords(typ)
	first, _, _ := strings.Cut(word, " ")
	if i := strings.IndexByte(first, '<'); i >= 0 { // BigQuery ARRAY<T>
		first, word = first[:i], first[:i]
	}
	if !ok {
		first = strings.ToUpper(strings.TrimSpace(typ[:max(0, strings.IndexByte(typ, '('))]))
		word, arg = first, ""
	}
	if mysqlFamily(from) {
		if k, ok := mysqlKind(word, first, arg, cast); ok {
			return k
		}
	}
	if from == keywords.DialectClickHouse {
		return clickHouseKind(first, arg)
	}
	k := func(kind typeKind) warehouseKind { return warehouseKind{kind: kind, args: arg} }
	integer := func(bits int) warehouseKind { return warehouseKind{kind: kindInt, size: bits} }
	float := func(bits int) warehouseKind { return warehouseKind{kind: kindFloat, size: bits} }
	switch word {
	case "BOOLEAN", "BOOL":
		return k(kindBool)
	case "TINYINT", "BYTEINT", "SMALLINT", "INT2":
		return integer(16)
	case "INT", "INTEGER", "INT4":
		return integer(32)
	case "BIGINT", "INT8", "INT64":
		return integer(64)
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER", "BIGNUMERIC", "BIGDECIMAL":
		if strings.HasPrefix(word, "BIG") && arg == "" {
			arg = "76,38"
		}
		return k(kindDecimal)
	case "REAL", "FLOAT4", "BINARY_FLOAT":
		if from == keywords.DialectSQLite {
			return float(64)
		}
		return float(32)
	case "FLOAT", "FLOAT8", "FLOAT64", "DOUBLE PRECISION", "DOUBLE", "BINARY_DOUBLE":
		if n, err := strconv.Atoi(arg); err == nil && n <= 24 && from != keywords.DialectOracle {
			return float(32)
		}
		return float(64)
	case "VARCHAR", "CHARACTER VARYING", "CHAR VARYING", "NVARCHAR", "NCHAR VARYING",
		"NATIONAL CHARACTER VARYING", "NATIONAL VARCHAR", "VARCHAR2", "NVARCHAR2":
		// SQL Server reads no length as 1 in a column and as 30 in a cast.
		if arg == "" && from == keywords.DialectSQLServer {
			if arg = "1"; cast {
				arg = "30"
			}
		}
		if arg == "" && from == keywords.DialectRedshift {
			arg = "256"
		}
		return k(kindVarchar)
	case "CHAR", "CHARACTER", "NCHAR", "NATIONAL CHARACTER", "NATIONAL CHAR", "BPCHAR":
		switch {
		case arg != "":
		case word == "BPCHAR":
			return warehouseKind{kind: kindVarchar}
		case cast && from == keywords.DialectSQLServer:
			arg = "30"
		case from == keywords.DialectSQLite:
			return warehouseKind{kind: kindVarchar}
		default:
			arg = "1"
		}
		return k(kindChar)
	case "TEXT", "STRING", "CLOB", "NCLOB", "LONG", "NTEXT", "CITEXT", "NAME", "SYSNAME":
		if word == "CITEXT" {
			return refusedKind("write a text column and compare LOWER() of the values")
		}
		if word == "STRING" { // Snowflake STRING(n), BigQuery STRING(n)
			return k(kindVarchar)
		}
		return warehouseKind{kind: kindVarchar}
	case "BYTEA", "BLOB", "IMAGE", "LONG RAW", "BYTES", "RAW", "VARBYTE", "BINARY VARYING", "VARBINARY":
		return k(kindBytes)
	case "BINARY":
		if arg == "" && from == keywords.DialectSQLServer {
			if arg = "1"; cast {
				arg = "30"
			}
		}
		return k(kindBytes)
	case "BIT":
		switch {
		case from == keywords.DialectSQLServer:
			return k(kindBool)
		case arg == "" || arg == "1":
			return refusedKind("write a BOOLEAN column, with TRUE and FALSE instead of B'1' and B'0'")
		}
		return refusedKind("use an integer or a binary type")
	case "BIT VARYING", "VARBIT":
		return refusedKind("use an integer or a binary type")
	case "DATE":
		return k(kindDate)
	case "TIME", "TIME WITHOUT TIME ZONE":
		return k(kindTime)
	case "TIMETZ", "TIME WITH TIME ZONE":
		return k(kindTimeTZ)
	case "DATETIME", "DATETIME2", "SMALLDATETIME", "TIMESTAMP_NTZ", "TIMESTAMPNTZ":
		return k(kindDateTime)
	case "TIMESTAMP":
		if from == keywords.DialectBigQuery {
			return k(kindTimestamp)
		}
		return warehouseKind{kind: kindDateTime, args: arg, hint: "TIMESTAMP"}
	case "TIMESTAMP WITHOUT TIME ZONE":
		return k(kindDateTime)
	case "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP_TZ", "TIMESTAMP_LTZ", "TIMESTAMPLTZ",
		"TIMESTAMP WITH LOCAL TIME ZONE", "DATETIMEOFFSET":
		return k(kindTimestamp)
	case "JSON", "JSONB", "SUPER", "VARIANT", "OBJECT":
		return warehouseKind{kind: kindJSON}
	case "UUID", "UNIQUEIDENTIFIER":
		return warehouseKind{kind: kindUUID}
	case "YEAR":
		return integer(16)
	case "INET", "CIDR", "MACADDR", "MACADDR8":
		return refusedKind("store the address as text")
	case "TSVECTOR", "TSQUERY", "HSTORE", "OID", "REGCLASS", "XML", "SQL_VARIANT", "HIERARCHYID", "ROWID", "UROWID", "BFILE",
		"INT4RANGE", "INT8RANGE", "NUMRANGE", "TSRANGE", "TSTZRANGE", "DATERANGE", "MAP", "STRUCT", "HLLSKETCH":
		return refusedKind("store the value as text, or as JSON in the target's type")
	case "ARRAY":
		return refusedKind("use the target's array or JSON type")
	}
	if serialType(word) {
		return refusedKind("write an integer key that the application or GENERATE_UUID() fills")
	}
	return warehouseKind{}
}

func serialType(word string) bool {
	switch word {
	case "SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL2", "SERIAL4", "SERIAL8":
		return true
	}
	return false
}

// mysqlKind reads the types whose name or modifiers are MySQL's.
func mysqlKind(word, first, arg string, cast bool) (warehouseKind, bool) {
	unsigned := strings.HasSuffix(word, " UNSIGNED")
	if strings.Contains(word, "ZEROFILL") {
		return refusedKind("pad the number with LPAD() where it is shown"), true
	}
	bits := 0
	switch first {
	case "TINYINT", "SMALLINT", "YEAR":
		// A TINYINT UNSIGNED or YEAR fits in 16 bits.
		if bits = 16; first == "SMALLINT" && unsigned {
			bits = 32
		}
	case "MEDIUMINT", "INT", "INTEGER":
		if bits = 32; first != "MEDIUMINT" && unsigned {
			bits = 64
		}
	case "BIGINT":
		if bits = 64; unsigned {
			return warehouseKind{kind: kindDecimal, args: "20,0"}, true
		}
	case "SIGNED":
		bits = 64
	case "UNSIGNED":
		return refusedKind("write CAST(x AS BIGINT) for numbers of 0 or more; the source reads -1 as 18446744073709551615"), true
	case "DECIMAL", "NUMERIC", "DEC", "FIXED":
		if arg == "" {
			arg = "10,0"
		}
		return warehouseKind{kind: kindDecimal, args: arg}, true
	case "FLOAT", "DOUBLE", "REAL":
		if strings.Contains(arg, ",") {
			return refusedKind("the source rounds to the scale; write DECIMAL" + "(" + arg + ")"), true
		}
		size := 64
		if n, err := strconv.Atoi(arg); first == "FLOAT" && (err != nil || n <= 24) {
			size = 32
		}
		return warehouseKind{kind: kindFloat, size: size}, true
	case "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "TEXT":
		return warehouseKind{kind: kindVarchar}, true
	case "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "BLOB":
		return warehouseKind{kind: kindBytes}, true
	case "CHAR":
		if cast && arg == "" { // any length, unlike a column
			return warehouseKind{kind: kindVarchar}, true
		}
	case "BIT":
		if arg == "" || arg == "1" {
			return warehouseKind{kind: kindBool}, true
		}
	case "TIMESTAMP":
		return warehouseKind{kind: kindTimestamp, args: arg, hint: "TIMESTAMP"}, true
	case "ENUM":
		return refusedKind("write a text column; the target does not check a list of values"), true
	case "SET":
		return refusedKind("write a text column that holds the values separated by commas"), true
	}
	if bits == 0 {
		return warehouseKind{}, false
	}
	return warehouseKind{kind: kindInt, size: bits}, true
}

// clickHouseKind reads a ClickHouse type without Nullable and LowCardinality.
func clickHouseKind(name, arg string) warehouseKind {
	integer := func(bits int) warehouseKind { return warehouseKind{kind: kindInt, size: bits} }
	switch name {
	case "INT8", "INT16", "UINT8", "TINYINT", "SMALLINT":
		return integer(16)
	case "INT32", "UINT16", "INT", "INTEGER":
		return integer(32)
	case "INT64", "UINT32", "BIGINT":
		return integer(64)
	case "UINT64":
		return warehouseKind{kind: kindDecimal, args: "20,0"}
	case "FLOAT32", "FLOAT":
		return warehouseKind{kind: kindFloat, size: 32}
	case "FLOAT64", "DOUBLE":
		return warehouseKind{kind: kindFloat, size: 64}
	case "DECIMAL", "NUMERIC":
		return warehouseKind{kind: kindDecimal, args: arg}
	case "DECIMAL32":
		return warehouseKind{kind: kindDecimal, args: "9," + arg}
	case "DECIMAL64":
		return warehouseKind{kind: kindDecimal, args: "18," + arg}
	case "DECIMAL128":
		return warehouseKind{kind: kindDecimal, args: "38," + arg}
	case "DECIMAL256":
		return warehouseKind{kind: kindDecimal, args: "76," + arg}
	case "STRING", "VARCHAR", "TEXT", "CHAR":
		// ClickHouse ignores the length of VARCHAR(n).
		return warehouseKind{kind: kindVarchar}
	case "BOOL", "BOOLEAN":
		return warehouseKind{kind: kindBool}
	case "DATE", "DATE32":
		return warehouseKind{kind: kindDate}
	case "DATETIME", "DATETIME64", "TIMESTAMP":
		return warehouseKind{kind: kindTimestamp, args: arg, hint: "DATETIME"}
	case "UUID":
		return warehouseKind{kind: kindUUID}
	case "JSON":
		return warehouseKind{kind: kindJSON}
	case "ENUM8", "ENUM16", "ENUM":
		return refusedKind("write a text column; the target does not check a list of values")
	case "FIXEDSTRING":
		return refusedKind("write a text or binary column; the source pads the value with zero bytes")
	case "INT128", "INT256", "UINT128", "UINT256":
		return refusedKind("write a decimal type that holds the values, or text")
	case "IPV4", "IPV6":
		return refusedKind("store the address as text")
	case "ARRAY", "MAP", "TUPLE", "NESTED", "VARIANT", "DYNAMIC", "AGGREGATEFUNCTION", "SIMPLEAGGREGATEFUNCTION":
		return refusedKind("use the target's array or JSON type")
	}
	return warehouseKind{}
}

// decimalArgs splits "p,s". ok is false without a precision.
func decimalArgs(args string) (p, s int, ok bool) {
	a, b, _ := strings.Cut(args, ",")
	p, err := strconv.Atoi(strings.TrimSpace(a))
	if err != nil {
		return 0, 0, false
	}
	if b = strings.TrimSpace(b); b != "" {
		if s, err = strconv.Atoi(b); err != nil {
			return 0, 0, false
		}
	}
	return p, s, true
}

func decimalText(p, s int) string { return "(" + strconv.Itoa(p) + "," + strconv.Itoa(s) + ")" }

// length returns the length of a character or binary type; ok is false when
// the type has none, as in VARCHAR(MAX).
func (k warehouseKind) length() (n int, ok bool) {
	f := strings.Fields(k.args)
	if len(f) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(f[0]) // Oracle's unit may follow: 20 BYTE
	return n, err == nil
}

func (k warehouseKind) sized(name, unsized string) string {
	if n, ok := k.length(); ok {
		return name + "(" + strconv.Itoa(n) + ")"
	}
	return unsized
}

func (k warehouseKind) bigQuery() (name, hint string) {
	switch k.kind {
	case kindInt:
		return "INT64", ""
	case kindBool:
		return "BOOL", ""
	case kindFloat:
		return "FLOAT64", ""
	case kindDecimal:
		p, s, ok := decimalArgs(k.args)
		switch {
		case !ok:
			return "NUMERIC", ""
		case s < 0 || p-s > 38 || s > 38:
			return "", "BIGNUMERIC has at most 38 digits on each side of the point"
		case p-s > 29 || s > 9:
			return "BIGNUMERIC" + decimalText(p, s), ""
		}
		return "NUMERIC" + decimalText(p, s), ""
	case kindChar, kindVarchar:
		return k.sized("STRING", "STRING"), ""
	case kindBytes:
		return k.sized("BYTES", "BYTES"), ""
	case kindDate:
		return "DATE", ""
	case kindTime:
		return "TIME", ""
	case kindTimeTZ:
		return "", "store the time in UTC in a TIME column"
	case kindDateTime:
		if k.hint != "" { // TIMESTAMP keeps its name
			return k.hint, ""
		}
		return "DATETIME", ""
	case kindTimestamp:
		return "TIMESTAMP", ""
	case kindJSON:
		return "JSON", ""
	case kindUUID:
		return "STRING(36)", ""
	}
	return "", ""
}

func (k warehouseKind) redshift() (name, hint string) {
	switch k.kind {
	case kindInt:
		switch k.size {
		case 16:
			return "SMALLINT", ""
		case 32:
			return "INT", ""
		}
		return "BIGINT", ""
	case kindBool:
		return "BOOLEAN", ""
	case kindFloat:
		if k.size == 32 {
			return "REAL", ""
		}
		return "DOUBLE PRECISION", ""
	case kindDecimal:
		return k.decimal38("DECIMAL")
	case kindChar:
		return k.sized("CHAR", "CHAR(1)"), ""
	case kindVarchar:
		// Redshift reads TEXT and VARCHAR without a length as VARCHAR(256).
		if n, ok := k.length(); ok && n > 65535 {
			return "VARCHAR(MAX)", ""
		}
		return k.sized("VARCHAR", "VARCHAR(MAX)"), ""
	case kindBytes:
		return k.sized("VARBYTE", "VARBYTE(16777216)"), ""
	case kindDate:
		return "DATE", ""
	case kindTime:
		return "TIME", "" // six digits, and no precision to give
	case kindTimeTZ:
		return "TIMETZ", ""
	case kindDateTime:
		return "TIMESTAMP", ""
	case kindTimestamp:
		if k.hint == "TIMESTAMP" || k.hint == "DATETIME" { // MySQL's and ClickHouse's show no offset
			return "TIMESTAMP", ""
		}
		return "TIMESTAMPTZ", ""
	case kindJSON:
		return "SUPER", ""
	case kindUUID:
		return "VARCHAR(36)", ""
	}
	return "", ""
}

func (k warehouseKind) snowflake() (name, hint string) {
	switch k.kind {
	case kindInt:
		switch k.size {
		case 16:
			return "SMALLINT", ""
		case 32:
			return "INT", ""
		}
		return "BIGINT", ""
	case kindBool:
		return "BOOLEAN", ""
	case kindFloat:
		return "DOUBLE", "" // one 64-bit type under several names
	case kindDecimal:
		return k.decimal38("DECIMAL")
	case kindChar:
		return k.sized("CHAR", "CHAR(1)"), ""
	case kindVarchar:
		return k.sized("VARCHAR", "VARCHAR"), ""
	case kindBytes:
		return k.sized("BINARY", "BINARY"), ""
	case kindDate:
		return "DATE", ""
	case kindTime:
		return k.sized("TIME", "TIME"), ""
	case kindTimeTZ:
		return "", "store the time in UTC in a TIME column"
	case kindDateTime:
		if k.hint != "" {
			return k.sized(k.hint, k.hint), ""
		}
		return k.sized("TIMESTAMP_NTZ", "TIMESTAMP_NTZ"), ""
	case kindTimestamp:
		if k.hint == "TIMESTAMP" || k.hint == "DATETIME" {
			return k.sized("TIMESTAMP", "TIMESTAMP"), ""
		}
		return k.sized("TIMESTAMP_TZ", "TIMESTAMP_TZ"), ""
	case kindJSON:
		return "VARIANT", ""
	case kindUUID:
		return "UUID", ""
	}
	return "", ""
}

// decimal38 spells a decimal for a target with 38 digits.
func (k warehouseKind) decimal38(name string) (out, hint string) {
	p, s, ok := decimalArgs(k.args)
	if !ok {
		return name, ""
	}
	if p > 38 || s > 37 || s < 0 {
		return "", "the target's DECIMAL has at most 38 digits; give the precision the values need, or store text"
	}
	return name + decimalText(p, s), ""
}

// warehouseIdentity writes a column that numbers its rows. Redshift and
// Snowflake take explicit values into such a column only when it is a default
// identity (Redshift) and always (Snowflake); a dump inserts explicit values.
//
//	https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_TABLE_NEW.html
func warehouseIdentity(col *ast.ColumnDef, to keywords.SQLDialect) *TypeError {
	idx := autoIncrementIndex(col)
	standard := ""
	if idx < 0 {
		for i := range col.Constraints {
			if t := col.Constraints[i].Type; strings.HasPrefix(t, "GENERATED") && strings.HasSuffix(t, "AS IDENTITY") {
				idx, standard = i, t
			}
		}
	}
	if idx < 0 {
		return nil
	}
	c := &col.Constraints[idx]
	if to == keywords.DialectBigQuery {
		return &TypeError{Construct: "auto-increment column",
			Reason: "the auto-increment column " + col.Name + " cannot be transpiled to bigquery: it has no column that numbers rows",
			Hint:   "generate the key in the application, or write a STRING column with DEFAULT GENERATE_UUID()"}
	}
	if to == keywords.DialectRedshift {
		// The type must be INT or BIGINT.
		switch strings.ToUpper(strings.TrimSpace(col.Type)) {
		case "SMALLINT":
			col.Type = "INT"
		case "DECIMAL(20,0)": // MySQL BIGINT UNSIGNED
			col.Type = "BIGINT"
		}
	}
	if !defaultIdentity(c.Args) || c.Type == "IDENTITY" {
		return nil
	}
	if to == keywords.DialectRedshift && standard != "GENERATED ALWAYS AS IDENTITY" {
		*c = ast.ColumnConstraint{Type: "GENERATED BY DEFAULT AS IDENTITY", Args: "(1,1)"}
		return nil
	}
	*c = ast.ColumnConstraint{Type: "IDENTITY", Args: "(1,1)"}
	return nil
}

// sameWarehouseType reports a type that needs no rewrite because its words
// are the target's own, whatever kind it is.
func sameWarehouseType(typ string, from, to keywords.SQLDialect) bool {
	word, arg, ok := typeWords(typ)
	if !ok {
		return false
	}
	switch word {
	case "DATE", "BOOLEAN", "BOOL":
		return true
	case "SMALLINT", "INTEGER", "INT", "BIGINT":
		return arg == ""
	case "TINYINT":
		return arg == "" && to != keywords.DialectRedshift
	case "NUMERIC", "DECIMAL":
		p, s, ok := decimalArgs(arg)
		return arg == "" || ok && s >= 0 && (to != keywords.DialectBigQuery && p <= 38 || p-s <= 29 && s <= 9)
	case "CHAR", "CHARACTER", "VARCHAR", "CHARACTER VARYING", "NVARCHAR", "NCHAR":
		n, err := strconv.Atoi(arg)
		return err == nil && n <= 65535 && to != keywords.DialectBigQuery
	case "TEXT", "FLOAT", "FLOAT4", "FLOAT8", "REAL", "DOUBLE", "DOUBLE PRECISION", "NVARCHAR2", "VARCHAR2", "STRING", "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP WITHOUT TIME ZONE", "NUMBER":
		return to == keywords.DialectSnowflake && !strings.Contains(arg, " ")
	case "TIMESTAMP":
		return from != keywords.DialectBigQuery && (arg == "" || to == keywords.DialectSnowflake)
	}
	return false
}

// bigQueryCastStep moves the length or scale of a cast into a function:
// BigQuery takes a type with parameters in a column only.
//
// PostgreSQL: SELECT x::varchar(10), y::numeric(10,2)
// BigQuery:   SELECT LEFT(CAST(x AS STRING), 10), ROUND(CAST(y AS NUMERIC), 2)
func bigQueryCastStep() step {
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		c, ok := e.(*ast.CastExpression)
		if !ok || c == nil || c.TypeAsString {
			return e, nil
		}
		base, arg, ok := splitType(c.Type)
		if !ok || arg == "" {
			return e, nil
		}
		call := func(name string, n int) ast.Expression {
			c.Type = base
			return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{c, intLit(n)}}
		}
		switch strings.ToUpper(base) {
		case "STRING", "BYTES":
			if n, err := strconv.Atoi(arg); err == nil {
				return call("LEFT", n), nil
			}
		case "NUMERIC", "BIGNUMERIC", "DECIMAL", "BIGDECIMAL":
			if _, s, ok := decimalArgs(arg); ok {
				return call("ROUND", s), nil
			}
		}
		return e, nil
	})
}
