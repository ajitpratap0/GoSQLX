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
		// next token may start an operand or follow one.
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
// unlike the loop's prev, it skips a dropped ASC.
type foldCursor struct {
	ctx  operandCtx
	prev models.TokenType
	d    keywords.SQLDialect
}

// foldSign reports whether the sign token ts[i] is dropped in ModeFolded: it
// follows a token after which only an operand can start (c), and the next
// token is a numeric literal. The caller also requires that the literal is
// redacted, so a signed type modifier such as NUMERIC(5,-2) stays intact.
func foldSign(ts []models.TokenWithSpan, i int, c operandCtx) bool {
	j := skipSpace(ts, i+1)
	return j < len(ts) && ts[j].Token.Type == models.TokenTypeNumber && c != ctxValue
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
// with a type name and holds no brace outside quotes. The tokenizer already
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
		case '{', '}':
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
		case models.TokenTypeLBrace, models.TokenTypeSemicolon, models.TokenTypeEOF:
			return 0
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

// T-SQL statement words that foldBinds tracks. The tokenizer reads most
// of them as identifiers.
const (
	wordOther   uint8 = iota
	wordDeclare       // DECLARE
	wordExec          // EXEC, EXECUTE
	// wordExpr: a statement word followed by an expression: WHILE, PRINT,
	// RETURN, THROW.
	wordExpr
)

// classifyWord returns the statement word t spells, whatever its case.
func classifyWord(t *models.TokenWithSpan) uint8 {
	v := t.Token.Value
	if len(v) < 4 || len(v) > 7 {
		return wordOther
	}
	kind := wordOther
	switch v[0] | 0x20 {
	case 'd':
		if strings.EqualFold(v, "DECLARE") {
			kind = wordDeclare
		}
	case 'e':
		if strings.EqualFold(v, "EXEC") || strings.EqualFold(v, "EXECUTE") {
			kind = wordExec
		}
	case 'w', 'p', 'r', 't':
		if strings.EqualFold(v, "WHILE") || strings.EqualFold(v, "PRINT") || strings.EqualFold(v, "RETURN") || strings.EqualFold(v, "THROW") {
			kind = wordExpr
		}
	}
	if kind == wordOther || !word(*t) {
		return wordOther
	}
	return kind
}

// endsDeclare reports whether a token of type typ that spells word kind,
// at nesting depth 0, ends the name list of a DECLARE statement: FOR
// (DECLARE c CURSOR FOR ..) or the start of the next statement in a batch
// without separators.
func endsDeclare(typ models.TokenType, kind uint8) bool {
	switch typ {
	case models.TokenTypeFor, models.TokenTypeSelect, models.TokenTypeInsert, models.TokenTypeUpdate,
		models.TokenTypeDelete, models.TokenTypeMerge, models.TokenTypeSet, models.TokenTypeWith,
		models.TokenTypeIf, models.TokenTypeBegin:
		return true
	}
	return kind == wordExec || kind == wordExpr
}

// skipSpace returns the index of the first token at or after k that is not
// whitespace.
func skipSpace(ts []models.TokenWithSpan, k int) int {
	for k < len(ts) && ts[k].Token.Type == models.TokenTypeWhitespace {
		k++
	}
	return k
}

// assignedAt reports whether the tokens from ts[k] make the name before
// them an assignment target: '=', ':=' or a compound operator such as '+='.
// colonEq reports ':=', which only assigns. The normal form writes '+=' as
// '+ =', so a space may separate the two tokens.
func assignedAt(ts []models.TokenWithSpan, k int) (assign, colonEq bool) {
	k = skipSpace(ts, k)
	if k >= len(ts) {
		return false, false
	}
	switch typ := ts[k].Token.Type; {
	case typ == models.TokenTypeAssignment:
		return true, true
	case typ == models.TokenTypeEq:
		return true, false
	case typ.IsOperator():
		if e := skipSpace(ts, k+1); e < len(ts) && ts[e].Token.Type == models.TokenTypeEq {
			return true, false
		}
	}
	return false, false
}

// foldState is the statement context foldBinds needs to tell an @name that
// is a value (a parameter or a variable that is read) from one that is a
// name being declared or assigned.
type foldState struct {
	depth int
	// declare: inside the name list of a DECLARE statement.
	declare bool
	// exec: inside an EXEC or EXECUTE statement.
	exec bool
	// assign: in a list of assignments at depth 0 (after SET, or after a
	// SQL Server SELECT).
	assign bool
}

// update records a token of type typ that spells word kind at the end of
// a foldBinds step.
func (s *foldState) update(typ models.TokenType, kind uint8, d keywords.SQLDialect) {
	switch typ {
	case models.TokenTypeSemicolon:
		*s = foldState{}
		return
	case models.TokenTypeLParen:
		s.depth++
		return
	case models.TokenTypeRParen:
		if s.depth > 0 {
			s.depth--
		}
		return
	}
	if s.depth != 0 {
		return
	}
	// A statement word ends the DECLARE list, the EXEC arguments and the
	// assignment list before it (a T-SQL batch needs no separators).
	if endsDeclare(typ, kind) {
		s.declare, s.exec, s.assign = false, false, false
	}
	switch {
	case kind == wordDeclare:
		s.declare = true
	case kind == wordExec:
		s.exec = true
	case typ == models.TokenTypeSet:
		s.assign = true
	case typ == models.TokenTypeSelect && d == keywords.DialectSQLServer:
		s.assign = true
	case typ == models.TokenTypeFrom || typ == models.TokenTypeWhere:
		s.assign = false
	}
}

// boundName reports whether the @name ending before ts[end] is a name being
// bound rather than a value, so it keeps its spelling. No bind parameter can
// stand in these positions:
//   - a name in a DECLARE list (DECLARE @a INT, @b INT);
//   - an EXEC or EXECUTE argument name (EXEC p @a = 1, @b = 2) and the
//     return-status target (EXEC @rc = p);
//   - an assignment target: @v := .. anywhere; @v = .. (or +=, ..) right
//     after SET, or after a comma in a SET list (MySQL SET @a = 1, @b = 2,
//     UPDATE t SET @v = a); in SQL Server also after SELECT or a comma in
//     its select list (SELECT @a = 1, @b = 2 assigns; elsewhere it compares).
//
// prev is the type of the token before the @name and prevKind its word.
func (s *foldState) boundName(ts []models.TokenWithSpan, end int, prev models.TokenType, prevKind uint8, d keywords.SQLDialect) bool {
	comma := prev == models.TokenTypeComma && s.depth == 0
	if s.declare && (comma || prevKind == wordDeclare) {
		return true
	}
	assign, colonEq := assignedAt(ts, end)
	switch {
	case !assign:
		return false
	case colonEq:
		return true
	case s.exec && s.depth == 0:
		return true
	case prev == models.TokenTypeSet:
		return true
	case prev == models.TokenTypeSelect && d == keywords.DialectSQLServer:
		return true
	}
	return comma && s.assign
}

// foldBinds rewrites ts in place so that every bind parameter is one
// TokenTypePlaceholder token with value "?" spanning its source text, and
// returns the shortened slice. ts is the tokenizer's scratch, owned by the
// caller until the tokenizer goes back to the pool; the write index never
// passes the read index.
func foldBinds(ts []models.TokenWithSpan, d keywords.SQLDialect) []models.TokenWithSpan {
	doubleQuotedStrings := d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery
	// prev is the type of the token before the current one after folding,
	// prevKind its statement word and c the context after it.
	prev, prevKind := models.TokenTypeEOF, wordOther
	c := ctxQuery
	var st foldState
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
		v := ts[r].Token.Value
		kind := classifyWord(&ts[r])
		at := typ == models.TokenTypeAtSign || (typ == models.TokenTypePlaceholder && v != "" && v[0] == '@')
		// An '@' right after a value is not a variable: the account name
		// 'app'@'host' or the Oracle database link remote_table@prod_link.
		// In an EXEC statement outside Oracle, an @name after the procedure
		// name is an argument (EXEC p @x, EXEC p @id = 1; see boundName),
		// and after a T-SQL statement word that the tokenizer reads as an
		// identifier (WHILE @i < 10) it is a value.
		afterValue := at && !prev.IsKeyword() && !operandPunct(prev) &&
			!(st.exec && st.depth == 0 && d != keywords.DialectOracle) && prevKind != wordExpr
		n := 0
		switch typ {
		case models.TokenTypePlaceholder:
			// After '.', a placeholder token is a name part (Snowflake t.$1).
			if prev == models.TokenTypePeriod || afterValue {
				break
			}
			if bindPlaceholder(v, d) {
				n = 1
				// ?N outside SQLite: the dialect reads '?' alone.
				if v == "?" && c != ctxValue && r+1 < len(ts) && adjacent(ts[r], ts[r+1]) &&
					ts[r+1].Token.Type == models.TokenTypeNumber && allDigits(ts[r+1].Token.Value) {
					n = 2
				}
			}
		case models.TokenTypeColon, models.TokenTypeQuestion, models.TokenTypeMod, models.TokenTypeAtSign:
			if prev != models.TokenTypePeriod {
				n = bindTokens(ts, r, prev, c, afterValue, d, doubleQuotedStrings)
			}
		case models.TokenTypeLBrace:
			if d == keywords.DialectClickHouse {
				n = braceTokens(ts, r)
			}
		}
		// A bind is a whole value: followed by '.', the name is a record such
		// as the Oracle trigger correlation names :NEW and :OLD
		// (:NEW.id), which are no binds and must stay apart.
		if n > 0 && r+n < len(ts) && ts[r+n].Token.Type == models.TokenTypePeriod {
			n = 0
		}
		// An @name being declared or assigned is a name, not a value.
		bound := n > 0 && at && st.boundName(ts, r+n, prev, prevKind, d)
		if kind != wordOther || tokenClass(typ)&classTracked != 0 {
			st.update(typ, kind, d)
		}
		if bound {
			n = 0
			// MySQL reads @'a', @"a", @`a` and @a as one variable: write an
			// assigned one as @a, or @`a b` where the name needs quotes.
			if typ == models.TokenTypeAtSign {
				if name, ok := userVariableName(ts[r+1], doubleQuotedStrings); ok {
					ts[w] = userVariableToken(name)
					r++
					w++
					c = ctxValue
					prev, prevKind = models.TokenTypePlaceholder, wordOther
					continue
				}
			}
		}
		if n > 0 {
			ts[w] = models.TokenWithSpan{
				Token: models.Token{Type: models.TokenTypePlaceholder, Value: "?"},
				Start: ts[r].Start,
				End:   ts[r+n-1].End,
			}
			r += n - 1
			typ = models.TokenTypePlaceholder
			kind = wordOther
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
		c = advance(prev, c, &ts[w-1], d)
		prev, prevKind = typ, kind
	}
	return ts[:w]
}

// userVariableName returns the name of a MySQL user variable whose '@' is
// followed by the quoted token t: a string, a double-quoted token or a
// backtick name. It reports false for a name with U+FFFD or an invalid byte,
// which keeps its default spelling.
func userVariableName(t models.TokenWithSpan, doubleQuotedStrings bool) (string, bool) {
	t = dialectToken(t, doubleQuotedStrings)
	if !literalString(t.Token.Type) && t.Token.Type != models.TokenTypeDoubleQuotedString &&
		t.Token.Type != models.TokenTypeIdentifier {
		return "", false
	}
	if decoded(t.Token.Value) {
		return "", false
	}
	return t.Token.Value, true
}

// userVariableToken returns the variable token that the normal form writes
// as @name, or as @`name` (backticks doubled) when name is not a plain word.
// Both spellings tokenize back to one such token (TokenTypePlaceholder),
// which foldBinds writes the same way, so the token after it is spaced alike
// in both passes. It has no span: its text is not the source text, which the
// normal form would otherwise copy for an @ placeholder.
func userVariableToken(name string) models.TokenWithSpan {
	var v string
	if plainUserVariable(name) {
		v = "@" + name
	} else {
		v = "@`" + strings.ReplaceAll(name, "`", "``") + "`"
	}
	return models.TokenWithSpan{Token: models.Token{Type: models.TokenTypePlaceholder, Value: v}}
}

// plainUserVariable reports whether @name tokenizes as one variable: an
// ASCII letter or '_' followed by letters, digits, '_' and '$'.
func plainUserVariable(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z'):
		case i > 0 && (c == '$' || (c >= '0' && c <= '9')):
		default:
			return false
		}
	}
	return true
}
