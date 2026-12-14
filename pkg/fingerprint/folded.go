// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ModeFolded (version 3) is the version-2 normal form computed from a token
// stream in which every bind parameter is one placeholder token "?", plus
// one rule in appendNormalV2: a sign directly before a numeric literal that
// is redacted is dropped (see foldSign). A statement with no bind parameter
// and no signed literal therefore has the same normal form in both modes.

// operandBefore reports whether a token of type p is always followed by an
// operand, never by a binary operator: punctuation that opens a list, an
// operator, or a reserved keyword that introduces an expression. Keywords
// that can also be column names (KEY, FIRST, VALUE, ...) are excluded: a
// sign after them may be binary, and folding it would merge a - 1 with
// a + 1. Missing a fold only keeps two shapes apart; it never merges
// different shapes.
func operandBefore(p models.TokenType) bool {
	switch p {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeComma:
		// EOF (no token yet) and ';' start a statement.
		return true
	case models.TokenTypeQuestion, models.TokenTypeRParen, models.TokenTypeRBracket,
		models.TokenTypeLBrace, models.TokenTypeRBrace, models.TokenTypePeriod,
		models.TokenTypeColon, models.TokenTypeDoubleColon:
		// '?' is also the PostgreSQL key-exists operator: after it the
		// next token may start an operand or follow one.
		return false
	case models.TokenTypeSelect, models.TokenTypeWhere, models.TokenTypeOn, models.TokenTypeAnd,
		models.TokenTypeOr, models.TokenTypeNot, models.TokenTypeIn, models.TokenTypeLike,
		models.TokenTypeILike, models.TokenTypeBetween, models.TokenTypeCase, models.TokenTypeWhen,
		models.TokenTypeThen, models.TokenTypeElse, models.TokenTypeBy, models.TokenTypeOrderBy,
		models.TokenTypeGroupBy, models.TokenTypeHaving,
		models.TokenTypeLimit, models.TokenTypeOffset, models.TokenTypeAll, models.TokenTypeDefault,
		models.TokenTypeDistinct, models.TokenTypeInterval, models.TokenTypeInto, models.TokenTypeUsing:
		// INTO and USING: SELECT .. INTO :v, EXECUTE IMMEDIATE .. USING :a.
		return true
	}
	return p.IsOperator()
}

// foldSign reports whether the sign token ts[i] is dropped in ModeFolded: it
// follows a token after which only an operand can start (prev), and the next
// token is a numeric literal. The caller also requires that the literal is
// redacted, so a signed type modifier such as NUMERIC(5,-2) stays intact.
func foldSign(ts []models.TokenWithSpan, i int, prev models.TokenType) bool {
	j := i + 1
	for j < len(ts) && ts[j].Token.Type == models.TokenTypeWhitespace {
		j++
	}
	return j < len(ts) && ts[j].Token.Type == models.TokenTypeNumber && operandBefore(prev)
}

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
//     .NET drivers, except in Snowflake, where @name is a stage.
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
		// {name:Type}. The tokenizer also accepts a blank type when spaces
		// surround it ({ a : }), which it rejects without them; only a
		// parameter with a type is a bind, so both spellings stay as they are.
		c := strings.IndexByte(v, ':')
		return c > 0 && strings.TrimSpace(strings.TrimSuffix(v[c+1:], "}")) != ""
	case '@':
		return d != keywords.DialectSnowflake
	case '$':
		if allDigits(v[1:]) {
			return d != keywords.DialectSnowflake
		}
		return d == keywords.DialectSQLite && len(v) > 1
	}
	return false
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
// type of the preceding token after folding, and afterValue reports whether
// that token ends a value (a name, a literal or a closing bracket).
//   - :N and :name (a space may follow the colon), including a quoted name
//     such as Oracle :"Quoted Name", after a token that starts an operand:
//     not after '[', where :n is a PostgreSQL array slice bound, and not
//     after a value, where col:field is a Snowflake path.
//   - ?N after a token that starts an operand (also where the dialect
//     reads '?' as a placeholder token, see foldBinds).
//   - %s, %(name)s (Python DB-API) after a token that starts an operand:
//     in that position % cannot be the modulo operator.
//   - MySQL and MariaDB @'name', @"name" and @`name` user variables, unless
//     the '@' follows a value ('app'@'host' is an account name).
func bindTokens(ts []models.TokenWithSpan, i int, prev models.TokenType, afterValue bool, d keywords.SQLDialect, doubleQuotedStrings bool) int {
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
		if i+1 >= len(ts) || (!colonBinds && (prev == models.TokenTypeLBracket || !operandBefore(prev))) {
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
		if !operandBefore(prev) {
			return 0
		}
		if n, ok := next(1); ok && n.Token.Type == models.TokenTypeNumber && allDigits(n.Token.Value) {
			return 2
		}
	case models.TokenTypeMod:
		if !operandBefore(prev) {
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
		if literalString(k) || k == models.TokenTypeDoubleQuotedString ||
			(k == models.TokenTypeIdentifier && n.Token.Quote == '`') {
			return 2
		}
	}
	return 0
}

// foldBinds rewrites ts in place so that every bind parameter is one
// TokenTypePlaceholder token with value "?" spanning its source text, and
// returns the shortened slice. ts is the tokenizer's scratch, owned by the
// caller until the tokenizer goes back to the pool; the write index never
// passes the read index.
func foldBinds(ts []models.TokenWithSpan, d keywords.SQLDialect) []models.TokenWithSpan {
	doubleQuotedStrings := d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery
	prev := models.TokenTypeEOF
	w := 0
	for r := 0; r < len(ts); r++ {
		typ := ts[r].Token.Type
		if typ == models.TokenTypeEOF || typ == models.TokenTypeWhitespace {
			if w != r {
				ts[w] = ts[r]
			}
			w++
			continue
		}
		// An '@' right after a value is not a variable: the account name
		// 'app'@'host', the Oracle database link remote_table@prod_link, or
		// a procedure argument name (EXEC p @id = 1).
		afterValue := !operandBefore(prev) && !prev.IsKeyword()
		n := 0
		switch typ {
		case models.TokenTypePlaceholder:
			v := ts[r].Token.Value
			// After '.', a placeholder token is a name part (Snowflake t.$1).
			if prev == models.TokenTypePeriod || (v != "" && v[0] == '@' && afterValue) {
				break
			}
			if bindPlaceholder(v, d) {
				n = 1
				// ?N outside SQLite: the dialect reads '?' alone.
				if ts[r].Token.Value == "?" && operandBefore(prev) && r+1 < len(ts) && adjacent(ts[r], ts[r+1]) &&
					ts[r+1].Token.Type == models.TokenTypeNumber && allDigits(ts[r+1].Token.Value) {
					n = 2
				}
			}
		case models.TokenTypeColon, models.TokenTypeQuestion, models.TokenTypeMod, models.TokenTypeAtSign:
			if prev != models.TokenTypePeriod {
				n = bindTokens(ts, r, prev, afterValue, d, doubleQuotedStrings)
			}
		}
		// A bind is a whole value: followed by '.', the name is a record such
		// as the Oracle trigger correlation names :NEW and :OLD
		// (:NEW.id), which are no binds and must stay apart.
		if n > 0 && r+n < len(ts) && ts[r+n].Token.Type == models.TokenTypePeriod {
			n = 0
		}
		if n > 0 {
			start, end := ts[r].Start, ts[r+n-1].End
			ts[w] = models.TokenWithSpan{
				Token: models.Token{Type: models.TokenTypePlaceholder, Value: "?"},
				Start: start,
				End:   end,
			}
			r += n - 1
			typ = models.TokenTypePlaceholder
		} else if w != r {
			ts[w] = ts[r]
		}
		w++
		// The normal form drops ASC unless it is a dotted name part, so the
		// token before it is the context the next normalization sees.
		if typ == models.TokenTypeAsc && prev != models.TokenTypePeriod &&
			(r+1 >= len(ts) || ts[r+1].Token.Type != models.TokenTypePeriod) {
			continue
		}
		prev = typ
	}
	return ts[:w]
}
