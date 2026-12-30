// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// REGEXP_REPLACE(s, pattern, replacement) replaces every match in MySQL,
// MariaDB, Oracle, Snowflake, Redshift, BigQuery, SQL Server 2025 and
// ClickHouse (where it names replaceRegexpAll), and only the first in
// PostgreSQL:
//
//	https://www.postgresql.org/docs/17/functions-matching.html
//	https://dev.mysql.com/doc/refman/8.4/en/regexp.html
//	https://mariadb.com/kb/en/regexp_replace/
//	https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/REGEXP_REPLACE.html
//	https://docs.snowflake.com/en/sql-reference/functions/regexp_replace
//	https://docs.aws.amazon.com/redshift/latest/dg/REGEXP_REPLACE.html
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/string_functions
//	https://learn.microsoft.com/en-us/sql/t-sql/functions/regexp-replace-transact-sql
//	https://clickhouse.com/docs/sql-reference/functions/string-replace-functions

// regexpCall is what a REGEXP_REPLACE call asks for beyond its first three
// arguments.
type regexpCall struct {
	first bool   // replace the first match only
	match string // "", "i" or "c": case rule written in the call
}

func regexpDialect(d keywords.SQLDialect) bool {
	switch d {
	case dPostgres, dMySQL, dMariaDB, dOracle, dSnowflake, keywords.DialectRedshift, dBigQuery, dSQLServer, dClickHouse:
		return true
	}
	return false
}

// positionalRegexp reports the engines that take (s, p, r, position,
// occurrence, match_type).
func positionalRegexp(d keywords.SQLDialect) bool {
	return d == dMySQL || d == dOracle || d == dSnowflake || d == dSQLServer
}

func translateRegexpReplace(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	if len(f.Arguments) < 3 || !regexpDialect(from) || !regexpDialect(to) {
		return f, nil
	}
	refuse := func(why, hint string) (ast.Expression, error) {
		return nil, &UnsupportedConstructError{Construct: "REGEXP_REPLACE() " + why, Pos: f.Pos, Target: to, Hint: hint}
	}
	if why := replacementDiffers(f.Arguments[2], from, to); why != "" {
		return refuse(why, "write the replacement in the target's syntax after transpiling a call without it")
	}
	str := func(s string) ast.Expression { return &ast.LiteralValue{Value: s, Type: "string"} }
	num := func(s string) ast.Expression { return &ast.LiteralValue{Value: s, Type: "int"} }
	// MySQL matches case by collation, and its default ones ignore case; the
	// sources other than MariaDB match case unless the call says otherwise.
	byCollation := from == dMySQL || from == dMariaDB
	// The same argument list means the same call here.
	if positionalRegexp(from) && positionalRegexp(to) {
		if to != dMySQL || byCollation || len(f.Arguments) > 5 {
			return f, nil
		}
		// The defaults left out are position 1 and occurrence 0.
		tail := []ast.Expression{num("1"), num("0"), str("c")}
		args := slices.Concat(f.Arguments, tail[len(f.Arguments)-3:])
		return &ast.FunctionCall{Name: f.Name, Arguments: args, Pos: f.Pos}, nil
	}
	c, ok := parseRegexpCall(f.Arguments, from)
	if !ok {
		return refuse("with these position, occurrence or flag arguments",
			"only the first or every match from position 1, with the flags i or c, can be translated")
	}
	out := &ast.FunctionCall{Name: f.Name, Arguments: f.Arguments[:3:3], Pos: f.Pos}
	if to == dMySQL && !byCollation && c.match == "" {
		c.match = "c"
	}
	switch {
	case to == dPostgres:
		// Case-sensitive is the default.
		flags := strings.TrimSuffix(c.match, "c")
		if !c.first {
			flags = "g" + flags
		}
		if flags != "" {
			out.Arguments = append(out.Arguments, str(flags))
		}
	case positionalRegexp(to):
		if c.first || c.match != "" {
			occurrence := "0"
			if c.first {
				occurrence = "1"
			}
			out.Arguments = append(out.Arguments, num("1"), num(occurrence))
			if c.match != "" {
				out.Arguments = append(out.Arguments, str(c.match))
			}
		}
	case c.first && to == dClickHouse && c.match != "i":
		out.Name = "replaceRegexpOne"
	case c.first:
		return refuse("that replaces only the first match",
			"the target replaces every match and takes no occurrence; anchor the pattern to the one match, or replace it in the application")
	case to == keywords.DialectRedshift && c.match != "":
		out.Arguments = append(out.Arguments, num("1"), str(c.match))
	case c.match == "i" || c.match == "c" && to == dMariaDB:
		return refuse("with a case flag", "the target takes no flag argument; put (?i) or (?-i) in the pattern")
	}
	return out, nil
}

// parseRegexpCall reads the arguments after the replacement. ok is false for
// anything outside first or every match from position 1 with i or c.
func parseRegexpCall(args []ast.Expression, from keywords.SQLDialect) (regexpCall, bool) {
	c := regexpCall{first: from == dPostgres}
	rest := args[3:]
	if len(rest) == 0 {
		return c, true
	}
	flags := func(e ast.Expression, allowed string) bool {
		l, ok := e.(*ast.LiteralValue)
		if !ok || l == nil {
			return false
		}
		s, ok := stringValue(l)
		if !ok {
			return false
		}
		for i := 0; i < len(s); i++ {
			switch {
			case strings.IndexByte(allowed, s[i]) < 0:
				return false
			case s[i] == 'g':
				c.first = false
			default:
				c.match = s[i : i+1] // the last one wins
			}
		}
		return true
	}
	number := func(e ast.Expression, want ...string) (string, bool) {
		l, ok := e.(*ast.LiteralValue)
		if !ok || l == nil || strings.EqualFold(l.Type, "string") {
			return "", false
		}
		s, _ := l.Value.(string)
		for _, w := range want {
			if s == w {
				return s, true
			}
		}
		return "", false
	}
	switch {
	case from == dPostgres:
		return c, len(rest) == 1 && flags(rest[0], "gic")
	case positionalRegexp(from):
		if _, ok := number(rest[0], "1"); !ok || len(rest) > 3 {
			return c, false
		}
		if len(rest) > 1 {
			n, ok := number(rest[1], "0", "1")
			if !ok {
				return c, false
			}
			c.first = n == "1"
		}
		return c, len(rest) < 3 || flags(rest[2], "ic")
	case from == keywords.DialectRedshift:
		if _, ok := number(rest[0], "1"); !ok || len(rest) > 2 {
			return c, false
		}
		return c, len(rest) < 2 || flags(rest[1], "ic")
	}
	return c, false
}

// replacementDiffers names the part of a literal replacement string that the
// two engines read differently. MySQL writes a group as $1; the others as \1.
// SQL Server also reads & as the whole match.
func replacementDiffers(e ast.Expression, from, to keywords.SQLDialect) string {
	l, ok := e.(*ast.LiteralValue)
	if !ok || l == nil {
		return ""
	}
	s, ok := stringValue(l)
	if !ok {
		return ""
	}
	mysql := (from == dMySQL) != (to == dMySQL)
	if mysql && strings.ContainsAny(s, `$\`) {
		return "with a group reference in the replacement"
	}
	if (from == dSQLServer) != (to == dSQLServer) && strings.Contains(s, "&") {
		return "with & in the replacement"
	}
	if from == dMySQL && to == dMySQL {
		return ""
	}
	redshift := from == keywords.DialectRedshift || to == keywords.DialectRedshift
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		if redshift || i+1 >= len(s) || s[i+1] != '\\' && (s[i+1] < '1' || s[i+1] > '9') {
			return "with a backslash sequence in the replacement"
		}
		i++
	}
	return ""
}
