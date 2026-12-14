// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// This file holds the narrow exceptions to the support tables in hazards.go:
// forms of a refused construct that a target reads with the same meaning.
// Each one was checked by running the source and the target engine on the
// same data; anything outside the checked form stays refused.

// isProceduralUnitKind reports whether a UtilityStatement kind is a
// procedural unit kept as written: CREATE [OR REPLACE] PROCEDURE, FUNCTION,
// PACKAGE [BODY], TRIGGER or TYPE [BODY], or an anonymous block or
// declaration (BEGIN, DECLARE, PostgreSQL DO). The parser records CREATE OR
// REPLACE / OR ALTER under the plain CREATE kind.
func isProceduralUnitKind(kind string) bool {
	switch kind {
	case "BEGIN", "DECLARE", "DO":
		return true
	}
	rest, ok := strings.CutPrefix(kind, "CREATE ")
	if !ok {
		return false
	}
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	switch rest {
	case "PROCEDURE", "FUNCTION", "PACKAGE", "TRIGGER", "TYPE":
		return true
	}
	return false
}

// sameProceduralFamily reports whether a procedural body written for from
// runs unchanged on to: the same dialect, or MySQL and MariaDB. The generic
// dialect names no procedural language, so it shares none.
func sameProceduralFamily(from, to keywords.SQLDialect) bool {
	return from == to || mysqlFamily(from) && mysqlFamily(to)
}

// proceduralUnitRefused reports whether a verbatim statement of this kind
// from the source dialect cannot be carried to the target. MySQL DO evaluates
// expressions; it is not a code block.
func proceduralUnitRefused(kind string, from, to keywords.SQLDialect) bool {
	if kind == "DO" && from != dPostgres {
		return false
	}
	if isTopCompoundKind(kind) {
		// A compound statement outside a stored program runs only where it
		// was written: MySQL has none at the top level, unlike MariaDB.
		return from != to
	}
	return isProceduralUnitKind(kind) && !sameProceduralFamily(from, to)
}

// isTopCompoundKind reports whether a verbatim statement kind is procedural
// control flow kept at the top level of a script: MariaDB and BigQuery IF,
// WHILE, LOOP, REPEAT, FOR and CASE statements, and BigQuery RAISE and
// RETURN.
func isTopCompoundKind(kind string) bool {
	switch kind {
	case "IF", "WHILE", "LOOP", "REPEAT", "FOR", "CASE", "RAISE", "RETURN":
		return true
	}
	return false
}

// memoryEngineOnly reports whether a ClickHouse CREATE TABLE has no table
// option but ENGINE = Memory and none of the MergeTree clauses. MySQL and
// MariaDB have the same in-memory engine under the same name: rows live in
// RAM and are lost on restart.
func memoryEngineOnly(s *ast.CreateTableStatement) bool {
	if len(s.Options) != 1 || s.Engine != nil && !emptyEngineClauses(s.Engine) {
		return false
	}
	o := s.Options[0]
	return strings.EqualFold(o.Name, "ENGINE") && strings.EqualFold(o.Value, "Memory") &&
		o.Form == ast.TableOptionEquals && len(o.Args) == 0 && len(o.ValueArgs) == 0 && len(o.Sub) == 0
}

func emptyEngineClauses(e *ast.TableEngineClauses) bool {
	return e.PartitionBy == nil && e.PrimaryKey == nil && e.OrderBy == nil && e.SampleBy == nil &&
		len(e.TTL) == 0 && len(e.Settings) == 0 && e.Comment == nil
}

// clickHouseIntegerType reports whether a MySQL column type is an integer
// type with UNSIGNED or SIGNED that ClickHouse maps to an integer of the same
// range: TINYINT/SMALLINT/INT/INTEGER/BIGINT [(width)] [UNSIGNED|SIGNED]
// become (U)Int8/16/32/64. ZEROFILL, MEDIUMINT (ClickHouse widens it to 32
// bits) and UNSIGNED on DECIMAL or FLOAT (a ClickHouse syntax error) are not.
func clickHouseIntegerType(typ string) bool {
	fields := strings.Fields(strings.ToUpper(typ))
	if len(fields) != 2 || (fields[1] != "UNSIGNED" && fields[1] != "SIGNED") {
		return false
	}
	base := fields[0]
	if i := strings.IndexByte(base, '('); i >= 0 {
		if !strings.HasSuffix(base, ")") || !allDigits(base[i+1:len(base)-1]) {
			return false
		}
		base = base[:i]
	}
	switch base {
	case "TINYINT", "SMALLINT", "INT", "INTEGER", "BIGINT":
		return true
	}
	return false
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sameMeaningCall reports whether a call that the function table refuses for
// the target is one of the forms the target reads the same way.
//
//   - MySQL / MariaDB DATE_FORMAT(d, 'format') to ClickHouse, when the
//     format is a string literal that uses only the specifiers below:
//     ClickHouse DATE_FORMAT (formatDateTime) writes them identically.
//   - PostgreSQL STRING_AGG(x, 'sep') to ClickHouse, without ORDER BY in
//     the call and without OVER: both skip NULLs, return NULL for no rows
//     and leave the order unspecified.
func sameMeaningCall(f *ast.FunctionCall, from, to keywords.SQLDialect) bool {
	if to != dClickHouse || len(f.Arguments) != 2 || len(f.OrderBy) > 0 || len(f.WithinGroup) > 0 ||
		len(f.Parameters) > 0 || f.Over != nil || f.NullTreatment != "" {
		return false
	}
	arg, ok := stringLiteral(f.Arguments[1])
	if !ok {
		return false
	}
	switch {
	case mysqlFamily(from) && strings.EqualFold(f.Name, "DATE_FORMAT"):
		return !f.Distinct && f.Filter == nil && sameDateFormat(arg)
	case from == dPostgres && strings.EqualFold(f.Name, "STRING_AGG"):
		return true
	}
	return false
}

func stringLiteral(e ast.Expression) (string, bool) {
	l, ok := e.(*ast.LiteralValue)
	if !ok || l == nil || !strings.EqualFold(l.Type, "string") {
		return "", false
	}
	s, ok := l.Value.(string)
	return s, ok
}

// sameDateFormat reports whether every % specifier of a MySQL DATE_FORMAT
// format is one that ClickHouse formats identically (compared on MySQL 8.4,
// MariaDB 11 and ClickHouse 26 for DATE and DATETIME values): %Y %y %m %d
// %e %H %h %i %s %S %M %W %a %b %p %j %T %w and %%. Others differ (%c %k %l
// pad, %D %U %u %r and %f mean something else) or were not checked.
func sameDateFormat(format string) bool {
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i == len(format) {
			return false
		}
		if !strings.ContainsRune("YymdeHhisSMWabpjTw%", rune(format[i])) {
			return false
		}
	}
	return true
}
