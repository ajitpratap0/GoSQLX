// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// This file checks a PostgreSQL CREATE FUNCTION or CREATE PROCEDURE, whose
// language Redshift runs (pgUnitRefusal), against the Redshift grammar of
// the command. PostgreSQL takes more than Redshift does in both, and a
// routine kept as written must be one Redshift creates with the same
// meaning.
//
// CREATE FUNCTION
// (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_FUNCTION.html):
//
//	CREATE [ OR REPLACE ] FUNCTION name
//	( [ { py_arg_name py_arg_data_type | sql_arg_data_type } [ , ... ] ] )
//	RETURNS data_type
//	{ VOLATILE | STABLE | IMMUTABLE }
//	AS $$ { python_program | SELECT_clause } $$ LANGUAGE { plpythonu | sql }
//
// A SQL UDF takes data types only (its body reads $1, $2, ...), at most 32
// arguments, and its body is one SELECT clause without FROM, INTO, WHERE,
// GROUP BY, ORDER BY or LIMIT. The volatility is required and is not
// supplied here: it decides whether Redshift caches or pre-evaluates calls,
// and PostgreSQL's default (VOLATILE) is not a choice the author made.
// RETURNS SETOF / TABLE, argument modes and defaults and the other
// PostgreSQL clauses (STRICT, SECURITY, PARALLEL, COST, SET, ...) are not in
// the grammar.
//
// CREATE PROCEDURE
// (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_PROCEDURE.html):
//
//	CREATE [ OR REPLACE ] PROCEDURE name
//	( [ [ argname ] [ argmode ] argtype [, ...] ] )
//	[ NONATOMIC ]
//	AS $$ procedure_body $$ LANGUAGE plpgsql
//	[ { SECURITY INVOKER | SECURITY DEFINER } ]
//	[ SET configuration_parameter { TO value | = value } ]
//
// The argument mode is IN, OUT or INOUT (not VARIADIC), there are no
// argument defaults, at most 32 input and 32 output arguments, and SET takes
// a value (not FROM CURRENT). EXTERNAL SECURITY and TRANSFORM are not in the
// grammar.

const redshiftMaxRoutineArgs = 32

// redshiftRoutineRefusal returns why Redshift does not create a PostgreSQL
// CREATE FUNCTION (language sql or plpythonu) or CREATE PROCEDURE (language
// plpgsql) as written, or "" when it does. The text is tokenized, so words
// inside the quoted body or a quoted name are not read as clauses.
func redshiftRoutineRefusal(u *ast.UtilityStatement, from keywords.SQLDialect, lang string) string {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(from)
	spans, err := tkz.Tokenize([]byte(u.Text))
	if err != nil {
		return "it cannot be read as a routine"
	}
	toks := make([]models.Token, 0, len(spans))
	for _, s := range spans {
		if s.Token.Type == models.TokenTypeEOF || s.Token.Value == ";" {
			break
		}
		toks = append(toks, s.Token)
	}
	procedure := u.Kind == "CREATE PROCEDURE"
	command := "CREATE FUNCTION"
	if procedure {
		command = "CREATE PROCEDURE"
	}
	// The argument list is the first parenthesis after the routine name.
	open := -1
	for i, tk := range toks {
		if tk.Value == "(" {
			open = i
			break
		}
	}
	if open < 0 {
		return "it cannot be read as a routine"
	}
	end := matchingParen(toks, open)
	if end < 0 {
		return "it cannot be read as a routine"
	}
	if reason := redshiftArgsRefusal(splitTopLevel(toks[open+1:end]), procedure, lang); reason != "" {
		return reason
	}
	if procedure {
		return redshiftProcedureClausesRefusal(toks[end+1:])
	}
	return redshiftFunctionClausesRefusal(toks[end+1:], lang, command)
}

// redshiftArgsRefusal checks the argument list of a routine.
func redshiftArgsRefusal(args [][]models.Token, procedure bool, lang string) string {
	in, out := 0, 0
	for _, a := range args {
		if i := indexTopLevel(a, func(t models.Token) bool { return t.Value == "=" || isWordValue(t, "DEFAULT") }); i >= 0 {
			return "Redshift routines take no argument defaults"
		}
		mode := ""
		for _, at := range []int{0, 1} {
			if at < len(a)-1 && isArgMode(a[at]) {
				mode = strings.ToUpper(a[at].Value)
				a = append(a[:at:at], a[at+1:]...)
				break
			}
		}
		switch {
		case mode != "" && !procedure:
			return "Redshift functions take no argument modes (" + mode + ")"
		case mode == "VARIADIC":
			return "Redshift procedure argument modes are IN, OUT and INOUT, not VARIADIC"
		}
		if mode != "OUT" {
			in++
		}
		if mode == "OUT" || mode == "INOUT" {
			out++
		}
		if !procedure && lang == "sql" && typeEnd(a, 0) != len(a) {
			return "Redshift SQL functions take argument data types only, not named arguments"
		}
	}
	switch {
	case !procedure && in > redshiftMaxRoutineArgs:
		return fmt.Sprintf("Redshift functions take at most %d arguments", redshiftMaxRoutineArgs)
	case procedure && in > redshiftMaxRoutineArgs:
		return fmt.Sprintf("Redshift procedures take at most %d input arguments", redshiftMaxRoutineArgs)
	case procedure && out > redshiftMaxRoutineArgs:
		return fmt.Sprintf("Redshift procedures take at most %d output arguments", redshiftMaxRoutineArgs)
	}
	return ""
}

// redshiftFunctionClausesRefusal checks the clauses after the argument list
// of a CREATE FUNCTION and, for LANGUAGE sql, its body.
func redshiftFunctionClausesRefusal(toks []models.Token, lang, command string) string {
	returns, volatility := false, 0
	body := ""
	for i := 0; i < len(toks); {
		w := strings.ToUpper(toks[i].Value)
		switch {
		case w == "RETURNS" && isWordToken(toks[i]):
			next := ""
			if i+1 < len(toks) {
				next = strings.ToUpper(toks[i+1].Value)
			}
			if next == "NULL" {
				return "Redshift " + command + " takes no RETURNS NULL ON NULL INPUT clause"
			}
			end := typeEnd(toks, i+1)
			if next == "SETOF" || next == "TABLE" || end == i+1 {
				return "Redshift functions take RETURNS one data type"
			}
			returns = true
			i = end
		case (w == "VOLATILE" || w == "STABLE" || w == "IMMUTABLE") && isWordToken(toks[i]):
			volatility++
			i++
		case w == "AS" && isWordToken(toks[i]):
			i++
			if i < len(toks) && isStringToken(toks[i].Type) {
				body = toks[i].Value
				i++
			}
		case w == "LANGUAGE" && isWordToken(toks[i]):
			i += 2
		default:
			return fmt.Sprintf("Redshift %s takes no %s clause", command, toks[i].Value)
		}
	}
	if !returns {
		return "Redshift functions take RETURNS one data type"
	}
	if volatility != 1 {
		return "Redshift " + command + " requires one of VOLATILE, STABLE or IMMUTABLE"
	}
	if lang == "sql" && !redshiftSQLFunctionBody(body) {
		return "a Redshift SQL function body is a single SELECT without FROM, INTO, WHERE, GROUP BY, ORDER BY or LIMIT"
	}
	return ""
}

// redshiftProcedureClausesRefusal checks the clauses after the argument
// list of a CREATE PROCEDURE.
func redshiftProcedureClausesRefusal(toks []models.Token) string {
	for i := 0; i < len(toks); {
		w := strings.ToUpper(toks[i].Value)
		if !isWordToken(toks[i]) {
			return fmt.Sprintf("Redshift CREATE PROCEDURE takes no %s clause", toks[i].Value)
		}
		switch w {
		case "NONATOMIC":
			i++
		case "AS":
			i++
			if i < len(toks) && isStringToken(toks[i].Type) {
				i++
			}
		case "LANGUAGE":
			i += 2
		case "SECURITY":
			if i+1 >= len(toks) || !isWordValue(toks[i+1], "INVOKER") && !isWordValue(toks[i+1], "DEFINER") {
				return "Redshift CREATE PROCEDURE takes SECURITY INVOKER or SECURITY DEFINER"
			}
			i += 2
		case "SET":
			// SET name [.name] { TO | = } value [, value ...]
			i++
			for i < len(toks) && (isWordToken(toks[i]) && !isWordValue(toks[i], "TO") && !isWordValue(toks[i], "FROM") || toks[i].Value == ".") {
				i++
			}
			if i < len(toks) && isWordValue(toks[i], "FROM") {
				return "Redshift CREATE PROCEDURE takes SET parameter TO value, not SET FROM CURRENT"
			}
			if i >= len(toks) || !isWordValue(toks[i], "TO") && toks[i].Value != "=" {
				return "Redshift CREATE PROCEDURE takes SET parameter TO value"
			}
			i += 2
			for i+1 < len(toks) && toks[i].Value == "," {
				i += 2
			}
		default:
			return fmt.Sprintf("Redshift CREATE PROCEDURE takes no %s clause", toks[i].Value)
		}
	}
	return ""
}

// redshiftSQLFunctionBody reports whether a SQL UDF body is one SELECT
// clause without WITH, FROM, INTO, WHERE, GROUP BY, ORDER BY or LIMIT
// (OFFSET and FETCH included), as Redshift requires. Clauses of a nested
// query or function call (EXTRACT(YEAR FROM $1)) are not the body's own.
func redshiftSQLFunctionBody(body string) bool {
	tree, err := parser.ParseWithDialect(body, keywords.DialectRedshift)
	if err != nil {
		return false
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		return false
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	return ok && s != nil && s.With == nil && len(s.From) == 0 && len(s.Joins) == 0 && s.Where == nil &&
		len(s.GroupBy) == 0 && s.Having == nil && len(s.OrderBy) == 0 && s.Limit == nil && s.Offset == nil &&
		s.Fetch == nil && s.For == nil
}

// typeEnd returns the index after a PostgreSQL data type that starts at
// toks[i] (i when none starts there): a possibly schema-qualified name, the
// multi-word names (double precision, character varying, timestamp with
// time zone, interval day to second, ...), a parenthesised modifier and
// array brackets.
func typeEnd(toks []models.Token, i int) int {
	if i >= len(toks) || !isWordToken(toks[i]) {
		return i
	}
	last := strings.ToLower(toks[i].Value)
	j := i + 1
	for j+1 < len(toks) && toks[j].Value == "." && isWordToken(toks[j+1]) {
		last = strings.ToLower(toks[j+1].Value)
		j += 2
	}
	for j < len(toks) && isWordToken(toks[j]) && typeWordFollows(last, strings.ToLower(toks[j].Value)) {
		last = strings.ToLower(toks[j].Value)
		j++
	}
	if j < len(toks) && toks[j].Value == "(" {
		if k := matchingParen(toks, j); k > 0 {
			j = k + 1
		}
	}
	if j+2 < len(toks) && (isWordValue(toks[j], "WITH") || isWordValue(toks[j], "WITHOUT")) && (last == "time" || last == "timestamp") &&
		isWordValue(toks[j+1], "TIME") && isWordValue(toks[j+2], "ZONE") {
		j += 3
	}
	for j+1 < len(toks) && toks[j].Value == "[" {
		k := j + 1
		for k < len(toks) && toks[k].Value != "]" {
			k++
		}
		if k >= len(toks) {
			break
		}
		j = k + 1
	}
	return j
}

// typeWordFollows reports whether next continues a multi-word PostgreSQL
// type name whose previous word is prev.
func typeWordFollows(prev, next string) bool {
	switch prev {
	case "double":
		return next == "precision"
	case "character", "char", "bit":
		return next == "varying"
	case "national":
		return next == "character" || next == "char"
	case "interval", "year", "month", "day", "hour", "minute", "to":
		switch next {
		case "year", "month", "day", "hour", "minute", "second", "to":
			return true
		}
	}
	return false
}

func isArgMode(t models.Token) bool {
	switch strings.ToUpper(t.Value) {
	case "IN", "OUT", "INOUT", "VARIADIC":
		return isWordToken(t)
	}
	return false
}

// isWordToken reports whether t is a word (a keyword or an identifier,
// quoted or not), as opposed to punctuation, a number or a string.
func isWordToken(t models.Token) bool {
	if t.Type == models.TokenTypeDoubleQuotedString {
		return true
	}
	return t.Value != "" && isWordStart(t.Value[0]) && !isStringToken(t.Type)
}

func isWordStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isWordValue(t models.Token, upper string) bool {
	return t.Type != models.TokenTypeDoubleQuotedString && !isStringToken(t.Type) && strings.EqualFold(t.Value, upper)
}

// matchingParen returns the index of the ")" that closes toks[open], or -1.
func matchingParen(toks []models.Token, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		switch toks[i].Value {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTopLevel splits an argument list at the commas outside parentheses
// and brackets; an empty list has no arguments.
func splitTopLevel(toks []models.Token) [][]models.Token {
	if len(toks) == 0 {
		return nil
	}
	var parts [][]models.Token
	depth, start := 0, 0
	for i, t := range toks {
		switch t.Value {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ",":
			if depth == 0 {
				parts = append(parts, toks[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, toks[start:])
}

// indexTopLevel returns the index of the first token outside parentheses
// that satisfies match, or -1.
func indexTopLevel(toks []models.Token, match func(models.Token) bool) int {
	depth := 0
	for i, t := range toks {
		switch t.Value {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		default:
			if depth == 0 && match(t) {
				return i
			}
		}
	}
	return -1
}
