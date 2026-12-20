// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Bind-parameter recognition for ModeFolded: which placeholder tokens, and
// which runs of tokens the tokenizer split, spell one bind parameter.

// adjacent reports whether b starts exactly where a ends.
func adjacent(a, b models.TokenWithSpan) bool {
	return a.End.Line == b.Start.Line && a.End.Column == b.Start.Column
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

// bindPlaceholder reports whether a placeholder token the tokenizer produced
// is a bind parameter in dialect d.
//   - ?, ?N (SQLite), :N and :name (Oracle, SQLite), {name:Type}
//     (ClickHouse): always.
//   - @name: the parameter or variable of SQL Server, BigQuery, SQLite and
//     .NET drivers, except in Snowflake, where @name is a stage, and in
//     PostgreSQL and Redshift, where @ is the absolute-value operator
//     (PostgreSQL 17: SELECT @a is abs(a)).
//   - $N: PostgreSQL-style positional, except in Snowflake, where $N is a
//     column position of a staged file.
//   - $name: only SQLite binds it; elsewhere it is a variable or a pseudo
//     column ($action in SQL Server).
func bindPlaceholder(v string, d keywords.SQLDialect) bool {
	if v == "" {
		return false
	}
	switch v[0] {
	case '?', ':':
		return true
	case '{':
		// {name:Type}. The tokenizer reads any text up to the brace as the
		// type, including none ({ a : }), a number ({a:0}) and a brace
		// ({a:A { }); ClickHouse accepts only a type there, so only that is
		// a bind and the rest keep their spelling.
		c := strings.IndexByte(v, ':')
		return c > 0 && braceType(strings.TrimSuffix(v[c+1:], "}"))
	case '@':
		return d != keywords.DialectSnowflake && d != keywords.DialectPostgreSQL && d != keywords.DialectRedshift
	case '$':
		if allDigits(v[1:]) {
			return d != keywords.DialectSnowflake
		}
		return d == keywords.DialectSQLite && len(v) > 1
	}
	return false
}

// nameStart reports whether s starts like an unquoted name, which a
// ClickHouse type name also is: with a letter or '_'.
func nameStart(s string) bool {
	if s == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s)
	return r == '_' || unicode.IsLetter(r)
}

// braceType reports whether s, the text after the colon of a ClickHouse
// query parameter that the tokenizer read as one token, is a type: it starts
// with a type name and holds no brace and no '?' outside quotes. A '?' is
// no part of a type; it is also what a folded bind inside braces becomes,
// so a brace that held one stays apart when the normal form is read back. The tokenizer already
// balanced its parentheses. braceTokens applies the same rule to the split
// form, where a quoted string is one token.
func braceType(s string) bool {
	if !nameStart(strings.TrimLeft(s, " \t")) {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\'', '"', '`':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case '{', '}', '?':
			return false
		}
	}
	return true
}

// braceTokens returns how many tokens starting at the '{' ts[i] spell one
// ClickHouse query parameter {name:Type} that the tokenizer split, or 0.
// The tokenizer reads the parameter as one token only when no line break
// stands before the colon or in the type; ClickHouse skips line breaks like
// any space, and the normal form joins the tokens with spaces, which then
// read as one token. So the split form is the same bind: an unquoted name, a
// colon, and a type that starts with a type name and runs to the '}' that
// closes the brace, with balanced parentheses.
func braceTokens(ts []models.TokenWithSpan, i int) int {
	j := skipSpace(ts, i+1)
	if j >= len(ts) || !word(ts[j]) || delimited(ts[j]) {
		return 0
	}
	j = skipSpace(ts, j+1)
	if j >= len(ts) || ts[j].Token.Type != models.TokenTypeColon {
		return 0
	}
	j = skipSpace(ts, j+1)
	if j >= len(ts) || !word(ts[j]) || delimited(ts[j]) || !nameStart(ts[j].Token.Value) {
		return 0
	}
	depth := 0
	for ; j < len(ts); j++ {
		switch ts[j].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			if depth--; depth < 0 {
				return 0
			}
		case models.TokenTypeRBrace:
			if depth == 0 {
				return j - i + 1
			}
			return 0
		case models.TokenTypeLBrace, models.TokenTypeSemicolon, models.TokenTypeEOF, models.TokenTypeQuestion:
			return 0
		case models.TokenTypePlaceholder:
			if strings.HasPrefix(ts[j].Token.Value, "?") {
				return 0
			}
		}
	}
	return 0
}

// word reports whether t is an unquoted identifier or a keyword.
func word(t models.TokenWithSpan) bool {
	return (t.Token.Type == models.TokenTypeIdentifier && t.Token.Quote == 0) || t.Token.Type.IsKeyword()
}

// pyformatType reports whether t is the conversion letter of a Python
// DB-API placeholder: %s, or psycopg's %b (binary) and %t (text).
func pyformatType(t models.TokenWithSpan) bool {
	if t.Token.Type != models.TokenTypeIdentifier || t.Token.Quote != 0 {
		return false
	}
	v := t.Token.Value
	return v == "s" || v == "b" || v == "t"
}

// bindTokens returns how many tokens starting at ts[i] spell one bind
// parameter that the tokenizer split into several tokens, or 0. prev is the
// type of the preceding token after folding, c the context after it (see
// nextCtx), and afterValue reports whether that token ends a value (a name,
// a literal or a closing bracket).
//   - :N and :name (a space may follow the colon), including a quoted name
//     such as Oracle :"Quoted Name", after a token that starts an operand:
//     not after '[', where :n is a PostgreSQL array slice bound, and not
//     after a value, where col:field is a Snowflake path.
//   - ?N after a token that starts an operand (also where the dialect
//     reads '?' as a placeholder token, see foldBinds).
//   - %s, %(name)s (Python DB-API) after a token that starts an operand:
//     in that position % cannot be the modulo operator.
//   - MySQL and MariaDB @'name', @"name" and @`name` user variables (MySQL
//     8.4 reads all three and @name as one variable), unless the '@' follows
//     a value ('app'@'host' is an account name).
func bindTokens(ts []models.TokenWithSpan, i int, prev models.TokenType, c operandCtx, afterValue bool, d keywords.SQLDialect, doubleQuotedStrings bool) int {
	t := ts[i]
	next := func(k int) (models.TokenWithSpan, bool) {
		if i+k >= len(ts) || !adjacent(ts[i+k-1], ts[i+k]) {
			return models.TokenWithSpan{}, false
		}
		return dialectToken(ts[i+k], doubleQuotedStrings), true
	}
	switch t.Token.Type {
	case models.TokenTypeColon:
		// Oracle and SQLite read :name as a bind wherever it stands, and the
		// normal form writes ':' and a name as :name, so there the context
		// does not matter.
		colonBinds := d == keywords.DialectOracle || d == keywords.DialectSQLite
		if i+1 >= len(ts) || (!colonBinds && (prev == models.TokenTypeLBracket || c == ctxValue)) {
			return 0
		}
		// Like the version-2 bind rule, a space may follow the colon: the
		// formatter writes Oracle :x as ': x' when it parses without a
		// dialect.
		n := dialectToken(ts[i+1], doubleQuotedStrings)
		// Any name, quoted or not, as in the version-2 rule: the normal form
		// drops quotes a name does not need, so :"x" must fold like :x.
		if (n.Token.Type == models.TokenTypeNumber && allDigits(n.Token.Value)) || word(n) || nameToken(n) {
			return 2
		}
	case models.TokenTypeQuestion:
		if c == ctxValue {
			return 0
		}
		if n, ok := next(1); ok && n.Token.Type == models.TokenTypeNumber && allDigits(n.Token.Value) {
			return 2
		}
	case models.TokenTypeMod:
		if c == ctxValue {
			return 0
		}
		n, ok := next(1)
		if !ok {
			return 0
		}
		if pyformatType(n) {
			return 2
		}
		if n.Token.Type != models.TokenTypeLParen {
			return 0
		}
		if name, ok := next(2); !ok || !word(name) {
			return 0
		}
		if r, ok := next(3); !ok || r.Token.Type != models.TokenTypeRParen {
			return 0
		}
		if c, ok := next(4); ok && pyformatType(c) {
			return 5
		}
	case models.TokenTypeAtSign:
		if (d != keywords.DialectMySQL && d != keywords.DialectMariaDB) || afterValue {
			return 0
		}
		n, ok := next(1)
		if !ok {
			return 0
		}
		k := n.Token.Type
		// The tokenizer reads `name` as an identifier whose span is wider
		// than its value (see delimited).
		if literalString(k) || k == models.TokenTypeDoubleQuotedString ||
			(k == models.TokenTypeIdentifier && delimited(n)) {
			return 2
		}
	}
	return 0
}
