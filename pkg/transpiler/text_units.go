// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// lengthInBytes reports whether d's LENGTH counts bytes. The others count
// characters.
//
//	https://dev.mysql.com/doc/refman/8.4/en/string-functions.html#function_length
//	https://mariadb.com/kb/en/length/ (bytes outside Oracle mode)
//	https://clickhouse.com/docs/sql-reference/functions/string-functions#length
func lengthInBytes(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == dClickHouse
}

// translateTextLength names the function of the target that counts what the
// source counts, bytes or characters. SQL Server targets refuse LENGTH
// (target_calls_sqlserver.go).
//
//	https://www.postgresql.org/docs/current/functions-string.html
//	https://docs.aws.amazon.com/redshift/latest/dg/r_OCTET_LENGTH.html
//	https://www.sqlite.org/lang_corefunc.html#octet_length
//	https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/LENGTH.html
//	https://docs.snowflake.com/en/sql-reference/functions/octet_length
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/string_functions#octet_length
func translateTextLength(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) ast.Expression {
	if len(f.Arguments) != 1 || from == dGeneric || from == dSQLServer || to == dGeneric || to == dSQLServer || from == to {
		return f
	}
	bytes := false
	switch name {
	case "LENGTH":
		bytes = lengthInBytes(from)
	case "OCTET_LENGTH":
		bytes = true
	case "LENGTHB":
		if from != dOracle {
			return f
		}
		bytes = true
	case "LENGTHUTF8":
		if from != dClickHouse {
			return f
		}
	}
	switch {
	case bytes == lengthInBytes(to) && (bytes || name != "OCTET_LENGTH"):
		if name == "OCTET_LENGTH" {
			return f // every target that counts bytes has it
		}
		if bytes || to == dSQLite || to == dOracle || to == dSnowflake || name == "LENGTHUTF8" {
			f.Name = keepCase(f.Name, "LENGTH")
		}
	case !bytes:
		f.Name = keepCase(f.Name, "CHAR_LENGTH")
	case to == dSQLite:
		// OCTET_LENGTH needs SQLite 3.43.
		return &ast.FunctionCall{Name: "LENGTH", Arguments: []ast.Expression{castAs(f.Arguments[0], "BLOB")}, Pos: f.Pos}
	case to == dOracle:
		f.Name = keepCase(f.Name, "LENGTHB")
	default:
		f.Name = keepCase(f.Name, "OCTET_LENGTH")
	}
	return f
}

// keepCase returns to unless it is only another letter case of name.
func keepCase(name, to string) string {
	if len(name) == len(to) && hasPrefixFold(to, name) {
		return name
	}
	return to
}

// clickHouseText maps the functions that cut or turn a text around to the
// ones of ClickHouse that count characters: there SUBSTRING counts bytes.
//
//	https://clickhouse.com/docs/sql-reference/functions/string-functions#substringUTF8
var clickHouseText = map[string]string{
	"SUBSTR": "substringUTF8", "SUBSTRING": "substringUTF8", "LEFT": "leftUTF8", "RIGHT": "rightUTF8",
	"LPAD": "leftPadUTF8", "RPAD": "rightPadUTF8", "REVERSE": "reverseUTF8", "INSTR": "positionUTF8", "POSITION": "positionUTF8",
}

// clickHouseCharacters renames e if it is one of those calls.
func clickHouseCharacters(e ast.Expression) {
	f, ok := e.(*ast.FunctionCall)
	if !ok || f == nil || f.NameQuote != 0 || len(f.Arguments) == 0 {
		return
	}
	name := clickHouseText[strings.ToUpper(f.Name)]
	switch {
	case name == "":
		return
	case name == "positionUTF8":
		if s := positionOf(f.Arguments); s != nil { // POSITION(x IN s)
			f.Arguments = []ast.Expression{s, f.Arguments[0]}
		} else if len(f.Arguments) != 2 {
			return
		}
	default:
		for i, a := range f.Arguments { // SUBSTRING(s FROM 2 FOR 3)
			if k, ok := a.(*ast.KeywordArgument); ok && (k.Keyword == "FROM" || k.Keyword == "FOR") {
				f.Arguments[i] = k.Value
			}
		}
	}
	f.Name = name
}
