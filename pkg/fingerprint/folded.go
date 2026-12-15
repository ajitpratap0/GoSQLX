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

// operandPunct reports whether a token of type p that is not a keyword is
// always followed by an operand, never by a binary operator: punctuation
// that opens a list, or an operator.
func operandPunct(p models.TokenType) bool {
	switch p {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeComma:
		// EOF (no token yet) and ';' start a statement.
		return true
	case models.TokenTypeQuestion, models.TokenTypeRParen, models.TokenTypeRBracket,
		models.TokenTypeLBrace, models.TokenTypeRBrace, models.TokenTypePeriod,
		models.TokenTypeColon, models.TokenTypeDoubleColon:
		// '?' is also the PostgreSQL key-exists operator: after it the
		// next token may start an operand or follow one (see keyExists).
		return false
	}
	return p.IsOperator()
}

// operandKeyword reports whether keyword p introduces an expression when it
// is used as a keyword. INTO and USING: SELECT .. INTO :v, EXECUTE
// IMMEDIATE .. USING :a. FROM: SUBSTRING(s FROM -1) and IS DISTINCT FROM -1
// (see nextCtx); TO: SET x TO -1; RETURNING: DELETE .. RETURNING -1.
func operandKeyword(p models.TokenType) bool {
	switch p {
	case models.TokenTypeSelect, models.TokenTypeWhere, models.TokenTypeOn, models.TokenTypeAnd,
		models.TokenTypeOr, models.TokenTypeNot, models.TokenTypeIn, models.TokenTypeLike,
		models.TokenTypeILike, models.TokenTypeBetween, models.TokenTypeCase, models.TokenTypeWhen,
		models.TokenTypeThen, models.TokenTypeElse, models.TokenTypeBy, models.TokenTypeOrderBy,
		models.TokenTypeGroupBy, models.TokenTypeHaving,
		models.TokenTypeLimit, models.TokenTypeOffset, models.TokenTypeAll, models.TokenTypeDefault,
		models.TokenTypeDistinct, models.TokenTypeInterval, models.TokenTypeInto, models.TokenTypeUsing,
		models.TokenTypeFrom, models.TokenTypeTo, models.TokenTypeReturning:
		return true
	}
	return false
}

// Token classes for nextCtx and foldBinds, looked up per token. The first
// three equal the context the token sets (ctxValue, ctxOperand, ctxQuery).
const (
	classValue   uint8 = iota // ends a value, or a keyword nextCtx ignores
	classOperand              // punctuation or an operator after which an operand starts
	classQuery                // statement start, ';' and '('
	classSetOp                // UNION, EXCEPT, INTERSECT
	classKeyword              // an operand keyword (operandKeyword)
	classCount                // a keyword before a count: FETCH, FIRST, NEXT, ROWS, RANGE, GROUPS
	classMask    uint8 = 0x7f
	// classTracked marks the token types foldState.update records.
	classTracked uint8 = 0x80
)

// tokenClasses holds the class of every token type below its length.
var tokenClasses = func() (t [models.TokenRangeKeywordEnd + 32]uint8) {
	for i := range t {
		p := models.TokenType(i)
		switch {
		case p == models.TokenTypeEOF || p == models.TokenTypeSemicolon || p == models.TokenTypeLParen:
			t[i] = classQuery
		case p == models.TokenTypeUnion || p == models.TokenTypeExcept || p == models.TokenTypeIntersect:
			t[i] = classSetOp
		case p.IsKeyword() && operandKeyword(p):
			t[i] = classKeyword
		case p == models.TokenTypeFetch || p == models.TokenTypeFirst || p == models.TokenTypeNext ||
			p == models.TokenTypeRows || p == models.TokenTypeRange || p == models.TokenTypeGroups:
			t[i] = classCount
		case !p.IsKeyword() && operandPunct(p):
			t[i] = classOperand
		}
		switch p {
		case models.TokenTypeSemicolon, models.TokenTypeLParen, models.TokenTypeRParen,
			models.TokenTypeSet, models.TokenTypeSelect, models.TokenTypeFrom, models.TokenTypeWhere:
			t[i] |= classTracked
		default:
			if endsDeclare(p, wordOther) {
				t[i] |= classTracked
			}
		}
	}
	return t
}()

// tokenClass returns the class of token type p.
func tokenClass(p models.TokenType) uint8 {
	if uint(p) < uint(len(tokenClasses)) {
		return tokenClasses[p]
	}
	return classValue
}

// operandCtx says what may follow a token in ModeFolded.
type operandCtx uint8

const (
	// ctxValue: a binary operator may follow (the token ends a value), so a
	// sign is binary and '%', ':' and '?N' are no bind parameters.
	ctxValue operandCtx = iota
	// ctxOperand: only an operand can follow.
	ctxOperand
	// ctxQuery: an operand or a query can follow (statement start, '(', a
	// set operator); SELECT there is the keyword.
	ctxQuery
	// ctxWindow: the '(' of OVER (..): an operand can follow, and ROWS,
	// RANGE and GROUPS there start a frame.
	ctxWindow
	// ctxIs: after IS NOT, IS DISTINCT or IS NOT DISTINCT, where FROM can
	// only be the keyword of IS [NOT] DISTINCT FROM.
	ctxIs
	// ctxNot: after NOT that follows a value (a NOT BETWEEN, a NOT IN), where
	// the next keyword is the operator NOT negates.
	ctxNot
)

// nextCtx returns the context after token p, given the token pp before it
// and the context c after pp.
//
// A keyword introduces an operand only where it is a keyword. Engines accept
// most keywords as column names where an operand stands (ClickHouse accepts
// SELECT, WHERE, AND, LIMIT, OFFSET and more; MySQL, SQLite and SQL Server
// accept OFFSET; PostgreSQL accepts INTERVAL), and there a following sign is
// binary: offset - 1 and offset + 1 differ. So a keyword after a value (FROM
// t LIMIT -1) introduces an operand, while a keyword where an operand starts
// (SELECT offset - 1) is taken as a value, except where it can only be the
// keyword: SELECT that starts a query, DISTINCT and ALL right after SELECT or
// '(' (ClickHouse reads SELECT distinct - 1 and sum(all - 1) as modifiers),
// NOT, a keyword after NOT that follows a value (a NOT BETWEEN -1 AND 1),
// INTERVAL in MySQL and MariaDB, where it is reserved, and FROM in IS
// [NOT] DISTINCT FROM (ClickHouse reads SELECT DISTINCT from - 1 as a column
// named from). After '.' every keyword is a name part. Missing a fold only
// keeps two shapes apart; it never merges different shapes.
//
// A count follows some keywords and words, and a sign before it is unary
// (see countCtx and wordCtx): FETCH FIRST|NEXT n, a window frame unit
// (ROWS, RANGE, GROUPS) after a value or right after OVER (, BETWEEN after a
// frame unit, and a cursor FETCH or MOVE at the start of a statement.
func nextCtx(pp models.TokenType, c operandCtx, p models.TokenType, d keywords.SQLDialect) operandCtx {
	switch tokenClass(p) & classMask {
	case classValue:
		return ctxValue
	case classOperand:
		return ctxOperand
	case classQuery:
		if p == models.TokenTypeLParen && pp == models.TokenTypeOver {
			return ctxWindow
		}
		return ctxQuery
	case classSetOp:
		if c == ctxValue && pp != models.TokenTypePeriod {
			return ctxQuery
		}
		return ctxValue
	case classCount:
		return countCtx(pp, c, p)
	}
	// p is an operand keyword.
	if pp == models.TokenTypePeriod {
		return ctxValue
	}
	switch {
	case p == models.TokenTypeNot && pp == models.TokenTypeIs,
		p == models.TokenTypeDistinct && (pp == models.TokenTypeIs || (pp == models.TokenTypeNot && c == ctxIs)):
		return ctxIs
	case p == models.TokenTypeFrom && pp == models.TokenTypeDistinct && c == ctxIs:
		return ctxOperand
	}
	if c == ctxValue {
		if p == models.TokenTypeNot {
			return ctxNot
		}
		return ctxOperand
	}
	if c == ctxNot {
		return ctxOperand
	}
	switch p {
	case models.TokenTypeBetween:
		// ROWS BETWEEN -1 PRECEDING: after a frame unit BETWEEN is the
		// keyword.
		if pp == models.TokenTypeRows || pp == models.TokenTypeRange || pp == models.TokenTypeGroups {
			return ctxOperand
		}
	case models.TokenTypeSelect:
		if c == ctxQuery {
			return ctxOperand
		}
	case models.TokenTypeDistinct, models.TokenTypeAll:
		if c == ctxQuery {
			// UNION ALL SELECT, count(DISTINCT -1).
			return ctxQuery
		}
		if pp == models.TokenTypeSelect {
			return ctxOperand
		}
	case models.TokenTypeNot:
		return ctxOperand
	case models.TokenTypeInterval:
		if d == keywords.DialectMySQL || d == keywords.DialectMariaDB {
			return ctxOperand
		}
	}
	return ctxValue
}

// statementStart reports whether a token after pp, in context c, starts a
// statement.
func statementStart(pp models.TokenType, c operandCtx) bool {
	return c == ctxQuery && (pp == models.TokenTypeEOF || pp == models.TokenTypeSemicolon)
}

// countCtx returns the context after a classCount keyword p (see nextCtx).
// Each is a column name where an operand starts in some engine (PostgreSQL
// and ClickHouse: first, next, rows, range, groups; ClickHouse and SQLite:
// fetch), so outside the positions below it ends a value.
//   - FIRST and NEXT right after FETCH: FETCH FIRST -1 ROWS ONLY, and the
//     cursor FETCH NEXT.
//   - FETCH after a value (OFFSET 1 ROWS FETCH, OPEN c FETCH) or at the
//     start of a statement: the PostgreSQL cursor FETCH -1 FROM c.
//   - ROWS, RANGE and GROUPS after a value (ORDER BY a ROWS -1 PRECEDING,
//     OFFSET 5 ROWS) or right after OVER (.
func countCtx(pp models.TokenType, c operandCtx, p models.TokenType) operandCtx {
	if pp == models.TokenTypePeriod {
		return ctxValue
	}
	switch p {
	case models.TokenTypeFirst, models.TokenTypeNext:
		if pp == models.TokenTypeFetch {
			return ctxOperand
		}
	case models.TokenTypeFetch:
		if c == ctxValue || statementStart(pp, c) {
			return ctxOperand
		}
	default:
		if c == ctxValue || c == ctxWindow {
			return ctxOperand
		}
	}
	return ctxValue
}

// Words the tokenizer reads as identifiers that a count or an operand
// follows.
const (
	countNone      uint8 = iota
	countTop             // TOP
	countMove            // MOVE (a PostgreSQL cursor statement)
	countDirection       // RELATIVE, ABSOLUTE, FORWARD, BACKWARD (cursor FETCH and MOVE)
	countReturning       // RETURNING
	countSymmetric       // SYMMETRIC, ASYMMETRIC (BETWEEN SYMMETRIC in PostgreSQL)
)

// countWord returns the count word an identifier value spells, whatever its
// case.
func countWord(v string) uint8 {
	if len(v) < 3 || len(v) > 10 {
		return countNone
	}
	switch v[0] | 0x20 {
	case 't':
		if strings.EqualFold(v, "TOP") {
			return countTop
		}
	case 'm':
		if strings.EqualFold(v, "MOVE") {
			return countMove
		}
	case 's':
		if strings.EqualFold(v, "SYMMETRIC") {
			return countSymmetric
		}
	case 'r', 'a', 'f', 'b':
		if strings.EqualFold(v, "RELATIVE") || strings.EqualFold(v, "ABSOLUTE") ||
			strings.EqualFold(v, "FORWARD") || strings.EqualFold(v, "BACKWARD") {
			return countDirection
		}
		if strings.EqualFold(v, "RETURNING") {
			return countReturning
		}
		if strings.EqualFold(v, "ASYMMETRIC") {
			return countSymmetric
		}
	}
	return countNone
}

// topDialect reports whether TOP right after SELECT, DISTINCT or ALL is
// always the TOP clause in dialect d: TOP is reserved in SQL Server and
// Redshift, and ClickHouse reads SELECT top - 1 as the clause (a syntax
// error). Elsewhere top there is a column (PostgreSQL 17: SELECT top - 1).
func topDialect(d keywords.SQLDialect) bool {
	return d == keywords.DialectSQLServer || d == keywords.DialectRedshift || d == keywords.DialectClickHouse
}

// wordCtx returns the context after an unquoted identifier that spells count
// word w (see countWord), given the token type pp before it and the context
// c after pp. Elsewhere the word is a name and ends a value.
//   - TOP right after SELECT, DISTINCT or ALL in a topDialect: SELECT TOP -1.
//   - MOVE at the start of a statement: MOVE -1 FROM c.
//   - A direction right after FETCH or after MOVE at the start of a
//     statement: FETCH RELATIVE -1 FROM c.
//   - RETURNING after a value, like the operand keywords (see nextCtx):
//     DELETE FROM t WHERE a = 1 RETURNING -1. Where an operand starts it is
//     a column (ClickHouse, SQL Server: SELECT returning - 1).
//   - SYMMETRIC and ASYMMETRIC right after the keyword BETWEEN in
//     PostgreSQL, where both are reserved: a BETWEEN SYMMETRIC -1 AND 1.
//     Elsewhere they are column names (ClickHouse: a BETWEEN symmetric - 1
//     AND 3 subtracts).
func wordCtx(pp models.TokenType, c operandCtx, w uint8, d keywords.SQLDialect) operandCtx {
	switch w {
	case countTop:
		if topDialect(d) && c == ctxOperand &&
			(pp == models.TokenTypeSelect || pp == models.TokenTypeDistinct || pp == models.TokenTypeAll) {
			return ctxOperand
		}
	case countMove:
		if statementStart(pp, c) {
			return ctxOperand
		}
	case countDirection:
		// After an identifier, only MOVE at a statement start leaves an
		// operand context.
		if pp == models.TokenTypeFetch || (pp == models.TokenTypeIdentifier && c == ctxOperand) {
			return ctxOperand
		}
	case countReturning:
		if c == ctxValue && pp != models.TokenTypePeriod {
			return ctxOperand
		}
	case countSymmetric:
		if pp == models.TokenTypeBetween && c == ctxOperand && (d == keywords.DialectPostgreSQL || d == "") {
			return ctxOperand
		}
	}
	return ctxValue
}

// advance returns the ModeFolded context after token t, given the type pp
// of the token before it (a dropped ASC does not count) and the context c
// after that token. foldBinds and appendNormalV2 both use it, so the two
// passes agree.
func advance(pp models.TokenType, c operandCtx, t *models.TokenWithSpan, d keywords.SQLDialect) operandCtx {
	p := t.Token.Type
	if p == models.TokenTypeIdentifier {
		if w := countWord(t.Token.Value); w != countNone && !delimited(*t) {
			return wordCtx(pp, c, w, d)
		}
		return ctxValue
	}
	if k := tokenClass(p) & classMask; k < classQuery {
		// The tokenizer reads TO as a generic keyword.
		if p == models.TokenTypeKeyword && upperEqual(t.Token.Value, "TO") {
			return nextCtx(pp, c, models.TokenTypeTo, d)
		}
		return operandCtx(k)
	}
	return nextCtx(pp, c, p, d)
}

// foldCursor is the ModeFolded context appendNormalV2 keeps: ctx is the
// context after the token before (see advance), and prev that token's type;
// unlike the loop's prev, it skips a dropped ASC. operand reports whether
// only an operand could follow the token before prev, other than '(' and ','.
type foldCursor struct {
	ctx     operandCtx
	prev    models.TokenType
	operand bool
	d       keywords.SQLDialect
}

// step advances the cursor over token t.
func (f *foldCursor) step(t *models.TokenWithSpan) {
	f.operand = f.ctx == ctxOperand && f.prev != models.TokenTypeComma
	f.ctx = advance(f.prev, f.ctx, t, f.d)
	f.prev = t.Token.Type
}

// call reports, for the '(' after a name, whether the name follows an
// operator or an operand keyword, so the parentheses hold function
// arguments, as in DEFAULT abs(-1) in DDL. A type name follows a value (a
// column name, AS, '::'), and its parentheses hold a type modifier such as
// NUMERIC(5,-2). After '(' and ',' a name can be a nested type
// (Nullable(Decimal(10,2)), Map(String, Decimal(10,2))), so there the
// parentheses stay a possible modifier. It reports false outside ModeFolded
// (f is nil), where DDL treats both alike.
func (f *foldCursor) call() bool {
	return f != nil && f.operand
}

// foldSign reports whether the sign token ts[i] is dropped in ModeFolded: it
// follows a token after which only an operand can start (c), and the next
// token is a numeric literal. The caller also requires that the literal is
// redacted, so a signed type modifier such as NUMERIC(5,-2) stays intact.
func foldSign(ts []models.TokenWithSpan, i int, c operandCtx) bool {
	j := skipSpace(ts, i+1)
	return j < len(ts) && ts[j].Token.Type == models.TokenTypeNumber && c != ctxValue
}
