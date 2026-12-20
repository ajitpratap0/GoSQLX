// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// This file holds the narrow exceptions to the support tables in hazards.go:
// forms of a refused construct that a target reads with the same meaning.
// Each one was checked by running the source and the target engine on the
// same data; anything outside the checked form stays refused.

// isProceduralUnitKind reports whether a UtilityStatement kind is a
// procedural unit kept as written: CREATE [OR REPLACE] PROCEDURE, FUNCTION,
// PACKAGE [BODY], TRIGGER or TYPE [BODY], a PostgreSQL event trigger or a
// MySQL event (CREATE EVENT ... DO body), a Redshift or Snowflake external
// function, a Redshift or Oracle library, or an anonymous block or
// declaration (BEGIN, DECLARE, PostgreSQL DO). The parser records CREATE OR
// REPLACE / OR ALTER under the plain CREATE kind and CREATE CONSTRAINT
// TRIGGER under CREATE TRIGGER.
func isProceduralUnitKind(kind string) bool {
	switch kind {
	case "BEGIN", "DECLARE", "DO", "CREATE EXTERNAL FUNCTION":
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
	case "PROCEDURE", "FUNCTION", "PACKAGE", "TRIGGER", "TYPE", "EVENT", "LIBRARY":
		return true
	}
	return false
}

// sameProceduralFamily reports whether a procedural body written for from
// runs unchanged on to: the same dialect, MySQL and MariaDB (one routine
// language), or PostgreSQL and Redshift (Redshift stored procedures are
// PL/pgSQL). BigQuery scripting, T-SQL, PL/SQL, SQLite, Snowflake Scripting
// and ClickHouse are each their own family. The generic dialect names no
// procedural language, so it shares none.
func sameProceduralFamily(from, to keywords.SQLDialect) bool {
	return from == to || mysqlFamily(from) && mysqlFamily(to) || pgFamily(from) && pgFamily(to)
}

func pgFamily(d keywords.SQLDialect) bool { return d == dPostgres || d == keywords.DialectRedshift }

// proceduralUnitError returns the refusal of a verbatim procedural unit
// from the source dialect that cannot be carried to the target, at pos, or
// nil when the unit is kept. A unit that fails the target's grammar of the
// command (redshiftRoutineRefusal) names the reason after the standard
// message.
func proceduralUnitError(u *ast.UtilityStatement, from, to keywords.SQLDialect, pos models.Location) *UnsupportedConstructError {
	refused, reason := proceduralUnitRefusal(u, from, to)
	if !refused {
		return nil
	}
	e := &UnsupportedConstructError{Construct: u.Kind + " (procedural body kept as written)", Pos: pos, Target: to,
		Hint: "rewrite the body in the target's procedural language"}
	if reason != "" {
		e.Reason = fmt.Sprintf("%s is not supported in %s: %s", e.Construct, to, reason)
		e.Hint = "write the routine in the target's " + u.Kind + " syntax"
	}
	return e
}

// proceduralUnitRefusal reports whether a verbatim procedural unit from the
// source dialect cannot be carried to the target, and the reason when it is
// more specific than the procedural-language family. MySQL DO evaluates
// expressions; it is not a code block. Between PostgreSQL and Redshift the
// unit must also be one the target runs (pgUnitRefusal).
func proceduralUnitRefusal(u *ast.UtilityStatement, from, to keywords.SQLDialect) (bool, string) {
	if u.Kind == "DO" && from != dPostgres {
		return false, ""
	}
	if isTopCompoundKind(u.Kind) {
		// A compound statement outside a stored program runs only where it
		// was written: MySQL has none at the top level, unlike MariaDB.
		return from != to, ""
	}
	if !isProceduralUnitKind(u.Kind) {
		return false, ""
	}
	if !sameProceduralFamily(from, to) {
		return true, ""
	}
	if from != to && pgFamily(to) {
		return pgUnitRefusal(u, from, to)
	}
	return false, ""
}

// pgUnitRefusal reports whether a procedural unit of PostgreSQL or Redshift
// does not run as written on the other engine of the pair, with the reason
// when the language is right but the routine is outside Redshift's grammar
// of the command (redshiftRoutineRefusal).
//
// Redshift runs, per its SQL reference
// (https://docs.aws.amazon.com/redshift/latest/dg/c_SQL_commands.html):
//
//   - CREATE PROCEDURE ... LANGUAGE plpgsql, the only language it takes
//     (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_PROCEDURE.html);
//   - CREATE FUNCTION with an AS '...' or AS $$...$$ body and LANGUAGE sql or
//     plpythonu, the only two languages of scalar UDFs
//     (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_FUNCTION.html),
//     so not PL/pgSQL, plpython3u, C or a SQL-standard RETURN / BEGIN ATOMIC
//     body;
//   - its own CREATE EXTERNAL FUNCTION (Lambda UDF) and CREATE LIBRARY, and
//     BEGIN and DECLARE (a transaction and a cursor).
//
// It has no DO, CREATE TRIGGER, CREATE EVENT TRIGGER or CREATE TYPE: they
// are not among its commands, and triggers are listed under unsupported
// PostgreSQL features
// (https://docs.aws.amazon.com/redshift/latest/dg/c_unsupported-postgresql-features.html).
//
// PostgreSQL runs Redshift procedures and SQL UDFs, but not a plpythonu
// routine (PL/Python 2 was removed in PostgreSQL 15; PostgreSQL 17 reports
// language "plpythonu" does not exist), a Lambda UDF or CREATE LIBRARY.
func pgUnitRefusal(u *ast.UtilityStatement, from, to keywords.SQLDialect) (bool, string) {
	switch {
	case to == keywords.DialectRedshift:
		switch u.Kind {
		case "BEGIN", "DECLARE", "CREATE EXTERNAL FUNCTION", "CREATE LIBRARY":
			return false, ""
		case "CREATE PROCEDURE":
			lang, _ := routineLanguage(u.Text, from)
			if lang != "plpgsql" {
				return true, ""
			}
			reason := redshiftRoutineRefusal(u, from, lang)
			return reason != "", reason
		case "CREATE FUNCTION":
			lang, quoted := routineLanguage(u.Text, from)
			if !quoted || lang != "sql" && lang != "plpythonu" {
				return true, ""
			}
			reason := redshiftRoutineRefusal(u, from, lang)
			return reason != "", reason
		}
		return true, ""
	case to == dPostgres:
		switch u.Kind {
		case "CREATE EXTERNAL FUNCTION", "CREATE LIBRARY":
			return true, ""
		case "CREATE PROCEDURE", "CREATE FUNCTION":
			lang, _ := routineLanguage(u.Text, from)
			return lang == "plpythonu", ""
		}
		return false, ""
	}
	return true, ""
}

// routineLanguage returns the lower-cased name in a routine's LANGUAGE
// clause ("" when there is none) and whether the routine has a quoted body
// (AS '...' or AS $$...$$). The text is tokenized, so a LANGUAGE word inside
// a quoted body is not read as the clause.
func routineLanguage(text string, d keywords.SQLDialect) (lang string, quotedBody bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(d)
	tokens, err := tkz.Tokenize([]byte(text))
	if err != nil {
		return "", false
	}
	for i := 0; i+1 < len(tokens); i++ {
		word, next := &tokens[i].Token, &tokens[i+1].Token
		switch {
		case lang == "" && strings.EqualFold(word.Value, "LANGUAGE") && next.Type != models.TokenTypeEOF:
			lang = strings.ToLower(next.Value)
		case strings.EqualFold(word.Value, "AS") && isStringToken(next.Type):
			quotedBody = true
		}
	}
	return lang, quotedBody
}

func isStringToken(t models.TokenType) bool {
	switch t {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeEscapedStringLiteral:
		return true
	}
	return false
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
