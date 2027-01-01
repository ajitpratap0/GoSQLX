// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package parser - expressions_ops.go
// Operator and predicate helpers: bitwise and "other" binary operators,
// postfix AT TIME ZONE / COLLATE, IS forms, quantified ANY/ALL/SOME over
// arrays, and the dialect-specific word operators (DIV, MOD, XOR, GLOB, ...).

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// peekAt returns the token offset positions after the current one (1 is the
// next token), or an empty token past the end of input.
func (p *Parser) peekAt(offset int) models.TokenWithSpan {
	if i := p.currentPos + offset; i >= 0 && i < len(p.tokens) {
		return p.tokens[i]
	}
	return models.TokenWithSpan{}
}

// peekTypeAt returns the type of the token offset positions after the current
// one, or TokenTypeUnknown past the end of input.
func (p *Parser) peekTypeAt(offset int) models.TokenType {
	if i := p.currentPos + offset; i >= 0 && i < len(p.tokens) {
		return p.tokens[i].Token.Type
	}
	return models.TokenTypeUnknown
}

// nextAdjacent reports whether the token after the current one starts exactly
// where the current one ends, so that two tokens the tokenizer split apart
// (for example "<=" and ">") really were written as one operator ("<=>").
func (p *Parser) nextAdjacent(offset int) bool {
	prevEnd := p.currentToken.End
	if offset > 1 {
		prevEnd = p.peekAt(offset - 1).End
	}
	return prevEnd == p.peekAt(offset).Start
}

// peekValueIs reports whether the token offset positions ahead has the given
// upper-case text (matched case-insensitively, whatever its token type).
func (p *Parser) peekValueIs(offset int, upper string) bool {
	return equalsUpper(p.peekAt(offset).Token.Value, upper)
}

// otherOperatorsEqual reports whether ||, the bitwise operators and all other
// operators share one left-associative precedence below + and -. DuckDB
// follows PostgreSQL; Redshift derives from it and lists the bitwise
// operators in one group:
// https://www.postgresql.org/docs/17/sql-syntax-lexical.html#SQL-PRECEDENCE
// https://docs.aws.amazon.com/redshift/latest/dg/r_compound_expressions.html
func (p *Parser) otherOperatorsEqual() bool { return p.flavor >= flavorRedshift }

// bitwiseOperator reports the bitwise or "other" binary operator that starts
// at the current token: its text, its precedence (1 loosest) and how many
// tokens it spans. n is 0 when the current token starts no such operator.
//
// Precedence follows MySQL, the dialect that defines the most levels:
// "|" < "&" and the PostgreSQL operators < "<<" ">>". All of them bind
// looser than + - and || and tighter than comparisons. SQL Server treats & and
// | like + and -, which parseAdditiveExpression handles, so they are not
// reported here for that dialect.
func (p *Parser) bitwiseOperator() (op string, prec, n int) {
	pipePrec, shiftPrec := 1, 3
	if p.otherOperatorsEqual() {
		// PostgreSQL gives these operators the same left-associative
		// "any other operator" precedence, below arithmetic and power.
		// (DuckDB's -> binds looser than a comparison, see
		// parseDuckDBArrowTail.)
		if p.isJSONOperator() && !(p.duckDB() && p.isType(models.TokenTypeArrow)) || p.isType(models.TokenTypeStringConcat) {
			return p.currentToken.Token.Value, 2, 1
		}
		pipePrec, shiftPrec = 2, 2
	} else if p.dialectTyped == dialect.SQLite {
		pipePrec, shiftPrec = 2, 2
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypePipe:
		if p.IsSQLServer() {
			return "", 0, 0
		}
		return "|", pipePrec, 1
	case models.TokenTypeAmpersand:
		if p.IsSQLServer() {
			return "", 0, 0
		}
		if p.dialectTyped == dialect.BigQuery {
			return "&", 3, 1
		}
		return "&", 2, 1
	case models.TokenTypeCaret:
		if p.dialectTyped == dialect.BigQuery {
			return "^", 2, 1
		}
	case models.TokenTypeAtAt:
		return "@@", 2, 1
	case models.TokenTypeOverlap:
		// MySQL and MariaDB read && as logical AND (parseAndExpression).
		if p.isMySQLFamily() {
			return "", 0, 0
		}
		return "&&", 2, 1
	case models.TokenTypeSharp:
		if p.duckDB() { // #1 is a positional reference
			return "", 0, 0
		}
		return "#", 2, 1
	case models.TokenTypeCaretAt:
		if p.pgOperators() {
			if p.dialectTyped == dialect.PostgreSQL {
				p.markPostgreSQLForm()
			}
			return "^@", 2, 1
		}
	case models.TokenTypeTilde, models.TokenTypeTildeAsterisk,
		models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk:
		// The other dialects read the match operators as comparisons.
		if p.pgOperators() {
			return p.currentToken.Token.Value, 2, 1
		}
	case models.TokenTypeLtEq:
		// <=> is the null-safe equality operator in MySQL (a comparison, see
		// combinedComparison) and the cosine-distance operator of pgvector in
		// PostgreSQL.
		if p.peekTypeAt(1) == models.TokenTypeGt && p.pgOperators() && p.nextAdjacent(1) {
			return "<=>", 2, 2
		}
	case models.TokenTypeLt:
		switch p.peekTypeAt(1) {
		case models.TokenTypeLt:
			if p.nextAdjacent(1) {
				return "<<", p.warehouseShiftPrecedence(shiftPrec), 2
			}
		case models.TokenTypeArrow:
			// a <-> b: the distance operator of pg_trgm and pgvector.
			if p.pgOperators() && p.nextAdjacent(1) {
				return "<->", 2, 2
			}
		}
	case models.TokenTypeGt:
		if p.peekTypeAt(1) == models.TokenTypeGt && p.nextAdjacent(1) {
			return ">>", p.warehouseShiftPrecedence(shiftPrec), 2
		}
	// Single-token forms produced by the tokenizer.
	case models.TokenTypeShiftLeft:
		return "<<", p.warehouseShiftPrecedence(shiftPrec), 1
	case models.TokenTypeShiftRight:
		return ">>", p.warehouseShiftPrecedence(shiftPrec), 1
	case models.TokenTypeSpaceship:
		if p.pgOperators() {
			return "<=>", 2, 1
		}
	case models.TokenTypeIdentifier:
		// PostgreSQL's schema-qualified operator: a OPERATOR(pg_catalog.+) b.
		if p.peekTypeAt(1) == models.TokenTypeLParen && p.isWord("OPERATOR") {
			if p.dialectTyped == dialect.PostgreSQL {
				return "OPERATOR", 2, 2
			}
			if p.isGenericOrUnknownDialect() {
				if text, n := p.qualifiedOperator(); n > 0 {
					return text, 2, n
				}
			}
		}
	case models.TokenTypeAtSign:
		if p.dialectTyped == dialect.PostgreSQL {
			p.markPostgreSQLForm()
			return p.currentToken.Token.Value, 2, 1
		}
	case models.TokenTypeCustomBinaryOperator:
		if p.dialectTyped == dialect.PostgreSQL {
			switch p.currentToken.Token.Value {
			case "+=", "-=", "/=", "%=", "&=", "|=", "^=":
				return "", 0, 0 // other dialects' assignments; PostgreSQL has no such operator
			}
			p.markPostgreSQLForm()
			return p.currentToken.Token.Value, 2, 1
		}
		switch v := p.currentToken.Token.Value; v {
		case "<->", "<#>":
			// PostgreSQL's distance operators (pg_trgm, pgvector's <-> and
			// <#>). The capability flags the split: PostgreSQL and the
			// permissive no-dialect default accept them, the generic dialect
			// ("parse standard SQL only") rejects them.
			if p.Capabilities().SupportsDistanceOp || p.duckDB() && v == "<->" {
				return v, 2, 1
			}
		default:
			return p.vendorSymbolOperator(v)
		}
	}
	return "", 0, 0
}

// isGenericOrUnknownDialect reports whether no specific dialect is selected:
// the permissive default or the generic standard-SQL dialect.
func (p *Parser) isGenericOrUnknownDialect() bool {
	d := p.DialectTyped()
	return d == dialect.Unknown || d == dialect.Generic
}

// maxOperatorQualifierTokens bounds the tokens scanned inside OPERATOR( ... ).
const maxOperatorQualifierTokens = 12

// qualifiedOperator recognizes PostgreSQL's OPERATOR(schema.op) at the current
// token (the identifier OPERATOR, followed by "("). It returns the operator
// text as ast.IsOperatorText accepts it and the number of tokens it spans, or
// n == 0 when the tokens are not that form.
func (p *Parser) qualifiedOperator() (text string, n int) {
	// Offset 2 is the first token after "(".
	i := 2
	var qual []string
	for ; i < maxOperatorQualifierTokens; i++ {
		t := p.peekAt(i)
		if t.Token.Type != models.TokenTypeIdentifier || t.Token.Quote != 0 ||
			p.peekTypeAt(i+1) != models.TokenTypePeriod {
			break
		}
		qual = append(qual, t.Token.Value)
		i++ // the period
	}
	var op string
	for ; i < maxOperatorQualifierTokens; i++ {
		t := p.peekAt(i)
		switch t.Token.Type {
		case models.TokenTypeRParen:
			if op == "" {
				return "", 0
			}
			full := "OPERATOR(" + strings.Join(append(qual, op), ".") + ")"
			if len(qual) == 0 {
				full = "OPERATOR(" + op + ")"
			}
			if !ast.IsOperatorText(full) {
				return "", 0
			}
			return full, i + 1
		case models.TokenTypeEOF, models.TokenTypeUnknown, models.TokenTypeComma, models.TokenTypeLParen,
			models.TokenTypeSemicolon, models.TokenTypeIdentifier, models.TokenTypeString,
			models.TokenTypeSingleQuotedString, models.TokenTypeNumber:
			return "", 0
		}
		if i > 2 && p.peekAt(i-1).End != t.Start && op != "" {
			// Operator characters must be written together.
			return "", 0
		}
		op += t.Token.Value
	}
	return "", 0
}

// tokenTypeSet is a set of token types with a constant-time, inlinable
// membership test, for screens on the hot parsing paths.
type tokenTypeSet [512]bool

// newTokenTypeSet returns the set holding types.
func newTokenTypeSet(types ...models.TokenType) *tokenTypeSet {
	s := new(tokenTypeSet)
	for _, t := range types {
		s[t] = true
	}
	return s
}

// has reports whether t is in the set.
func (s *tokenTypeSet) has(t models.TokenType) bool {
	return uint(t) < uint(len(s)) && s[t]
}

// operandEndTypes holds the token types that no operator of any level or
// dialect consumes after an operand: every postfix, binary and predicate
// operator loop from parseJSONExpression up to parseExpression stops on them.
// They are all fixed-text punctuation or keywords, so none of the
// value-matched operators (ILIKE, REGEXP, XOR, DIV, GLOBAL, ...) can spell one.
var operandEndTypes = newTokenTypeSet(
	models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeSemicolon,
	models.TokenTypeFrom, models.TokenTypeWhere, models.TokenTypeGroup, models.TokenTypeHaving,
	models.TokenTypeOrder, models.TokenTypeLimit, models.TokenTypeOffset,
	models.TokenTypeJoin, models.TokenTypeInner, models.TokenTypeLeft, models.TokenTypeRight,
	models.TokenTypeFull, models.TokenTypeCross, models.TokenTypeOn, models.TokenTypeAs,
	models.TokenTypeWhen, models.TokenTypeThen, models.TokenTypeElse, models.TokenTypeEnd,
	models.TokenTypeAsc, models.TokenTypeDesc,
	models.TokenTypeUnion, models.TokenTypeExcept, models.TokenTypeIntersect,
)

// atOperandEnd reports whether the current token ends the expression at every
// precedence level (see operandEndTypes). The precedence-climbing levels use
// it to return an operand directly instead of probing each operator level.
func (p *Parser) atOperandEnd() bool {
	return operandEndTypes.has(p.currentToken.Token.Type)
}

// bitwiseEndTypes holds the token types at which no operator of the bitwise
// level or a tighter one (^, * / %, + -, ||, and the bitwise and "other"
// operators of bitwiseOperator) continues an operand: operandEndTypes plus
// the comparison operators that never start a bitwise operator and the
// predicate and logical keywords. (<, >, <= and <=> are left out: they can
// start <<, >>, <-> and pgvector's <=>.)
var bitwiseEndTypes = func() *tokenTypeSet {
	s := *operandEndTypes
	for _, t := range []models.TokenType{
		models.TokenTypeEq, models.TokenTypeNeq, models.TokenTypeGtEq, models.TokenTypeDoubleEq,
		models.TokenTypeTilde, models.TokenTypeTildeAsterisk,
		models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk,
		models.TokenTypeNot, models.TokenTypeBetween, models.TokenTypeLike, models.TokenTypeIn,
		models.TokenTypeIs, models.TokenTypeAnd, models.TokenTypeOr,
	} {
		s[t] = true
	}
	return &s
}()

// atBitwiseEnd reports whether no operator of the bitwise level or a tighter
// one continues an operand at the current token: a bitwiseEndTypes token, or
// <, > or <= not followed by the <, > or -> that would make it <<, <->, >>
// or <=> (see bitwiseOperator).
func (p *Parser) atBitwiseEnd() bool {
	switch t := p.currentToken.Token.Type; t {
	case models.TokenTypeDoubleEq:
		return true
	case models.TokenTypeLt, models.TokenTypeGt, models.TokenTypeLtEq:
		switch p.peekTypeAt(1) {
		case models.TokenTypeLt, models.TokenTypeGt, models.TokenTypeArrow:
			return false
		}
		return true
	default:
		return bitwiseEndTypes.has(t)
	}
}

// parseArithmeticTail continues the ^, * / %, + - and || levels after an
// operand parsed by parseJSONExpression; with parseJSONExpression it is
// parseStringConcatExpression.
func (p *Parser) parseArithmeticTail(left ast.Expression) (ast.Expression, error) {
	left, err := p.parsePowerTail(left)
	if err != nil {
		return nil, err
	}
	if left, err = p.parseMultiplicativeTail(left); err != nil {
		return nil, err
	}
	if left, err = p.parseAdditiveTail(left); err != nil {
		return nil, err
	}
	return p.parseStringConcatTail(left)
}

// parseBitwiseExpression parses the bitwise and "other" binary operators with
// precedence climbing: operators with a precedence below minPrec are left to
// the caller. The operands are string-concatenation expressions.
func (p *Parser) parseBitwiseExpression(minPrec int) (ast.Expression, error) {
	// parseStringConcatExpression, with a shortcut for an operand that no
	// operator of this level or a tighter one follows.
	left, err := p.parseJSONExpression()
	if err != nil {
		return nil, err
	}
	if p.atBitwiseEnd() && !(p.pgOperators() && p.isDuckDBMatchOperator()) {
		return left, nil
	}
	if left, err = p.parseArithmeticTail(left); err != nil {
		return nil, err
	}
	for {
		op, prec, n := p.bitwiseOperator()
		if n == 0 || prec < minPrec {
			return left, nil
		}
		if op == "OPERATOR" {
			if left, err = p.postgresQualifiedInfix(left, prec); err != nil {
				return nil, err
			}
			continue
		}
		if p.dialectTyped == dialect.PostgreSQL && p.postgresOperatorQuantifier(n) {
			p.markPostgreSQLForm()
			for range n {
				p.advance()
			}
			left, err = p.parseQuantifiedComparison(left, op)
			if err != nil {
				return nil, err
			}
			continue
		}
		legacyJSONCast := p.legacyShapes && p.IsPostgreSQL() && p.isJSONOperator()
		opPos := p.currentLocation()
		for range n {
			p.advance() // Consume the operator token(s)
		}
		rightStart := p.currentPos
		right, err := p.parseBitwiseExpression(prec + 1)
		if err != nil {
			return nil, err
		}
		binary := &ast.BinaryExpression{
			Left:       left,
			Operator:   op,
			Right:      right,
			Pos:        opPos,
			BitwiseXor: op == "^",
		}
		if binary.BitwiseXor {
			binary.Extras = &ast.BinaryExtras{BigQueryXor: true}
		}
		left = binary
		if cast, ok := right.(*ast.CastExpression); legacyJSONCast && ok {
			left = p.hoistLegacyCast(binary, cast, rightStart)
		}
	}
}

// hoistLegacyCast rebuilds the pre-v1.19 association of a JSON operator and a
// ::type cast on its right (WithLegacyExpressionShapes): the cast wraps the
// whole operation. Arithmetic and power operands keep their own root.
func (p *Parser) hoistLegacyCast(binary *ast.BinaryExpression, cast *ast.CastExpression, rightStart int) ast.Expression {
	casts := p.topLevelCastCount(rightStart)
	if casts == 0 {
		return binary
	}
	inner := cast
	for i := 1; i < casts; i++ {
		nested, ok := inner.Expr.(*ast.CastExpression)
		if !ok {
			break
		}
		inner = nested
	}
	binary.Right = inner.Expr
	inner.Expr = binary
	return cast
}

// topLevelCastCount distinguishes postfix :: casts from explicit CAST calls
// and casts within a parenthesized or subscript expression in a parsed operand.
func (p *Parser) topLevelCastCount(start int) int {
	depth, count := 0, 0
	for i := start; i < p.currentPos; i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeLBrace:
			depth++
		case models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypeRBrace:
			depth--
		case models.TokenTypeDoubleColon:
			if depth == 0 {
				count++
			}
		}
	}
	return count
}

// sqlServerBitwise reports whether the current token is a T-SQL bitwise
// operator (&, |, ^), which shares the additive precedence level there.
func (p *Parser) sqlServerBitwise() bool {
	t := p.currentToken.Token.Type
	return (t == models.TokenTypeAmpersand || t == models.TokenTypePipe || t == models.TokenTypeCaret) && p.IsSQLServer()
}

// wordMulOperator reports whether the current token is the integer division
// or modulo keyword operator (DIV, MOD) of MySQL, MariaDB or ClickHouse,
// returning its canonical text. They are reserved words in MySQL and
// MariaDB, so they cannot be an alias there. In ClickHouse a DIV or MOD
// followed by the end of the operand (FROM, ",", ")" ...) stays the alias it
// was read as before ClickHouse had the operators.
func (p *Parser) wordMulOperator() (string, bool) {
	if p.currentToken.Token.Type != models.TokenTypeIdentifier {
		return "", false
	}
	var op string
	switch v := p.currentToken.Token.Value; {
	case equalsUpper(v, "DIV"):
		op = "DIV"
	case equalsUpper(v, "MOD"):
		op = "MOD"
	default:
		return "", false
	}
	if p.isMySQLFamily() {
		return op, true
	}
	if p.IsClickHouse() && !operandEndTypes.has(p.peekToken().Token.Type) {
		return op, true
	}
	return "", false
}

// isLogicalAnd reports whether the current token is the AND operator,
// including MySQL's && synonym.
func (p *Parser) isLogicalAnd() bool {
	t := p.currentToken.Token.Type
	return t == models.TokenTypeAnd || (t == models.TokenTypeOverlap && p.isMySQLFamily())
}

// parseXorExpression parses MySQL's logical XOR, which binds looser than AND
// and tighter than OR. Other dialects have no XOR operator and fall straight
// through to AND.
func (p *Parser) parseXorExpression() (ast.Expression, error) {
	left, err := p.parseAndExpression()
	if err != nil {
		return nil, err
	}
	for p.currentToken.Token.Type == models.TokenTypeIdentifier && p.isMySQLFamily() && equalsUpper(p.currentToken.Token.Value, "XOR") {
		opPos := p.currentLocation()
		p.advance() // Consume XOR
		right, err := p.parseAndExpression()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpression{
			Left:     left,
			Operator: "XOR",
			Right:    right,
			Pos:      opPos,
		}
	}
	return left, nil
}

// parsePostfixOperators parses the postfix operators that bind tighter than
// the arithmetic operators: AT TIME ZONE zone and COLLATE name (PostgreSQL
// precedence: after :: and unary signs, before ^ * / + -). They chain to the
// left.
func (p *Parser) parsePostfixOperators(left ast.Expression) (ast.Expression, error) {
	for {
		switch {
		case p.currentToken.Token.Type == models.TokenTypeCollate:
			collate, err := p.parseCollateSuffix(left)
			if err != nil {
				return nil, err
			}
			left = collate
		case p.isAtLocal():
			left = &ast.AtTimeZoneExpression{Expr: left, Local: true, Pos: p.currentLocation()}
			p.advance() // Consume AT
			p.advance() // Consume LOCAL
		case p.isAtTimeZone():
			atPos := p.currentLocation()
			p.advance() // Consume AT
			p.advance() // Consume TIME
			p.advance() // Consume ZONE
			zone, err := p.parseZoneOperand()
			if err != nil {
				return nil, err
			}
			left = &ast.AtTimeZoneExpression{Expr: left, Zone: zone, Pos: atPos}
		default:
			return left, nil
		}
	}
}

// isAtLocal reports whether the current tokens spell Oracle or PostgreSQL AT LOCAL.
func (p *Parser) isAtLocal() bool {
	if p.currentToken.Token.Type != models.TokenTypeIdentifier || !equalsUpper(p.currentToken.Token.Value, "AT") {
		return false
	}
	return p.peekValueIs(1, "LOCAL") && p.dialectAllows(dialect.Oracle, dialect.PostgreSQL)
}

// isAtTimeZone reports whether the current tokens spell AT TIME ZONE.
func (p *Parser) isAtTimeZone() bool {
	if p.currentToken.Token.Type != models.TokenTypeIdentifier || !equalsUpper(p.currentToken.Token.Value, "AT") {
		return false
	}
	return p.peekValueIs(1, "TIME") && p.peekValueIs(2, "ZONE")
}

// parsePrimaryWithCasts parses a primary expression and the :: casts that
// follow it, which bind tighter than any operator, prefix signs included. In
// SQL Server the CLR member access on a call result binds as tightly, so it
// is consumed here too: -geography::Point(1, 2, 4326).Lat is
// -(geography::Point(1, 2, 4326).Lat), as parseJSONExpression reads it
// without the sign.
func (p *Parser) parsePrimaryWithCasts() (ast.Expression, error) {
	if p.duckDB() {
		return p.parseDuckDBOperand()
	}
	operand, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeColon) && p.dialectTyped == dialect.Snowflake {
		return p.parseVariantOperand(operand)
	}
	sqlServerMember := p.IsSQLServer()
	if sqlServerMember && p.isType(models.TokenTypePeriod) {
		if operand, err = p.parseCallResultAccess(operand); err != nil {
			return nil, err
		}
	}
	if operand, err = p.parsePostfixCasts(operand); err != nil {
		return nil, err
	}
	if sqlServerMember && p.isType(models.TokenTypePeriod) {
		return p.parseCallResultAccess(operand)
	}
	return operand, nil
}

// parsePostfixCasts wraps operand in the PostgreSQL-style postfix casts
// (operand::type::type) that follow it. In SQL Server "::" is a static member
// of a type instead (parseSQLServerColon).
func (p *Parser) parsePostfixCasts(operand ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeDoubleColon) {
		if p.IsSQLServer() {
			var err error
			if operand, err = p.parseSQLServerColon(operand); err != nil {
				return nil, err
			}
			continue
		}
		p.advance() // Consume ::
		dataType, err := p.parseDataType()
		if err != nil {
			return nil, err
		}
		var interval *ast.IntervalTypeModifier
		if len(dataType) == len("INTERVAL") && p.IsPostgreSQL() && equalsUpper(dataType, "INTERVAL") {
			if interval, err = p.postgresIntervalCast(); err != nil {
				return nil, err
			}
		}
		operand = &ast.CastExpression{Expr: operand, Type: dataType, DoubleColon: true, Interval: interval}
	}
	return operand, nil
}

// parseCollateSuffix parses COLLATE name, with an optionally schema-qualified
// name, after left. The current token must be COLLATE.
func (p *Parser) parseCollateSuffix(left ast.Expression) (ast.Expression, error) {
	collatePos := p.currentLocation()
	p.advance() // Consume COLLATE

	if !p.isIdentifier() && !p.isNonReservedKeyword() && !p.isStringLiteral() {
		return nil, p.expectedError("collation name")
	}
	name := p.currentToken.Token.Value
	if p.isStringLiteral() {
		p.advance() // Consume the string literal
		return &ast.CollateExpression{Expr: left, Collation: name, Literal: true, Pos: collatePos}, nil
	}
	quoted := p.isType(models.TokenTypeDoubleQuotedString)
	p.advance() // Consume the name

	// Schema-qualified name: the parts before the last one form Schema, so
	// a dot inside a quoted part ("en_US.utf8") is never read as a qualifier.
	schema := ""
	for p.isType(models.TokenTypePeriod) {
		p.advance() // Consume .
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("collation name")
		}
		if schema == "" {
			schema = name
		} else {
			schema += "." + name
		}
		name = p.currentToken.Token.Value
		quoted = p.isType(models.TokenTypeDoubleQuotedString)
		p.advance()
	}
	return &ast.CollateExpression{Expr: left, Schema: schema, Collation: name, Quoted: quoted, Pos: collatePos}, nil
}

// parseIsSuffix parses what follows IS [NOT] in a comparison. The current
// token is the one after IS (and NOT, when isNot is set).
//
//	IS [NOT] NULL                   IS NULL / IS NOT NULL
//	IS [NOT] TRUE | FALSE | UNKNOWN IS / IS NOT with a boolean literal
//	IS [NOT] DISTINCT FROM expr     IS [NOT] DISTINCT FROM
//	IS [NOT] expr                   SQLite only: null-safe equality
func (p *Parser) parseIsSuffix(left ast.Expression, isPos models.Location, isNot bool) (ast.Expression, error) {
	if p.IsOracle() && p.isType(models.TokenTypeOf) {
		return p.parseOracleTypeTest(left, isPos, isNot)
	}
	if p.isType(models.TokenTypeNull) {
		p.advance() // Consume NULL
		return &ast.BinaryExpression{
			Left:     left,
			Operator: "IS NULL",
			Right:    &ast.LiteralValue{Value: nil, Type: "null"},
			Not:      isNot,
			Pos:      isPos,
		}, nil
	}

	isOp := "IS"
	if isNot {
		isOp = "IS NOT"
	}

	switch {
	case p.isBooleanLiteral():
		right, err := p.parsePrimaryExpression()
		if err != nil {
			return nil, err
		}
		return &ast.BinaryExpression{Left: left, Operator: isOp, Right: right, Pos: isPos}, nil

	case p.currentToken.Token.Type == models.TokenTypeIdentifier && equalsUpper(p.currentToken.Token.Value, "UNKNOWN"):
		p.advance() // Consume UNKNOWN
		return &ast.BinaryExpression{
			Left:     left,
			Operator: isOp,
			Right:    &ast.LiteralValue{Value: "UNKNOWN", Type: "UNKNOWN"},
			Pos:      isPos,
		}, nil

	case p.isType(models.TokenTypeDistinct):
		p.advance() // Consume DISTINCT
		if !p.isType(models.TokenTypeFrom) {
			return nil, p.expectedError("FROM after IS DISTINCT")
		}
		p.advance() // Consume FROM
		right, err := p.parseBitwiseExpression(1)
		if err != nil {
			return nil, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse IS DISTINCT FROM operand: %v", err),
				p.currentLocation(),
				"",
			).WithCause(err)
		}
		op := "IS DISTINCT FROM"
		if isNot {
			op = "IS NOT DISTINCT FROM"
		}
		return &ast.BinaryExpression{Left: left, Operator: op, Right: right, Pos: isPos}, nil

	case p.IsSQLite():
		// SQLite: "a IS b" is null-safe equality, with any expression on the right.
		right, err := p.parseBitwiseExpression(1)
		if err != nil {
			return nil, err
		}
		return &ast.BinaryExpression{Left: left, Operator: isOp, Right: right, Pos: isPos}, nil
	}

	if pred := p.parseIsKeywordPredicate(); pred != "" {
		return &ast.IsPredicateExpression{Expr: left, Not: isNot, Predicate: pred, Pos: isPos}, nil
	}

	return nil, p.expectedError("NULL, TRUE, FALSE, UNKNOWN or DISTINCT FROM")
}

// parseIsKeywordPredicate parses the keyword phrase of IS [NOT] NAN,
// IS [NOT] INFINITE (Oracle) and IS [NOT] JSON ... (PostgreSQL 16, Oracle)
// at the current token. It returns the canonical upper-case phrase, or "" (and
// consumes nothing) when the current token starts none of them in this
// dialect.
func (p *Parser) parseIsKeywordPredicate() string {
	oracleLike := p.IsOracle() || p.isGenericOrUnknownDialect()
	switch {
	case p.IsOracle() && p.takeWords("A", "SET"):
		return "A SET"
	case p.IsOracle() && p.takeWords("EMPTY"):
		return "EMPTY"
	case oracleLike && p.isUnquotedWord("NAN"):
		p.advance()
		return "NAN"
	case oracleLike && p.isUnquotedWord("INFINITE"):
		p.advance()
		return "INFINITE"
	case (oracleLike || p.IsPostgreSQL()) && p.isUnquotedWord("JSON"):
		p.advance() // Consume JSON
		return p.parseIsJSONOptions(oracleLike)
	case p.IsPostgreSQL():
		return p.postgresXMLPredicate()
	}
	return ""
}

// parseIsJSONOptions parses the options that follow IS [NOT] JSON and returns
// the whole phrase. Each option is taken at most once, in any order:
// VALUE | ARRAY | OBJECT | SCALAR, WITH | WITHOUT UNIQUE [KEYS], and for
// Oracle FORMAT JSON, STRICT | LAX and ALLOW | DISALLOW SCALARS.
func (p *Parser) parseIsJSONOptions(oracleOptions bool) string {
	var b strings.Builder
	b.WriteString("JSON")
	var kind, format, mode, scalars, unique bool
	for {
		word := ""
		switch {
		case !kind && (p.isUnquotedWord("VALUE") || p.isUnquotedWord("ARRAY") ||
			p.isUnquotedWord("OBJECT") || p.isUnquotedWord("SCALAR")):
			kind, word = true, strings.ToUpper(p.currentToken.Token.Value)
		case !unique && (p.isUnquotedWord("WITH") || p.isUnquotedWord("WITHOUT")) && p.peekValueIs(1, "UNIQUE"):
			unique = true
			b.WriteByte(' ')
			b.WriteString(strings.ToUpper(p.currentToken.Token.Value))
			p.advance() // WITH / WITHOUT
			word = "UNIQUE"
			if p.peekValueIs(1, "KEYS") {
				p.advance() // UNIQUE
				b.WriteString(" UNIQUE")
				word = "KEYS"
			}
		case oracleOptions && !format && p.isUnquotedWord("FORMAT") && p.peekValueIs(1, "JSON"):
			format = true
			b.WriteString(" FORMAT")
			p.advance() // FORMAT
			word = "JSON"
		case oracleOptions && !mode && (p.isUnquotedWord("STRICT") || p.isUnquotedWord("LAX")):
			mode, word = true, strings.ToUpper(p.currentToken.Token.Value)
		case oracleOptions && !scalars && (p.isUnquotedWord("ALLOW") || p.isUnquotedWord("DISALLOW")) && p.peekValueIs(1, "SCALARS"):
			scalars = true
			b.WriteByte(' ')
			b.WriteString(strings.ToUpper(p.currentToken.Token.Value))
			p.advance() // ALLOW / DISALLOW
			word = "SCALARS"
		default:
			return b.String()
		}
		b.WriteByte(' ')
		b.WriteString(word)
		p.advance()
	}
}

// parseBetweenSymmetry consumes the optional SYMMETRIC or ASYMMETRIC keyword
// after BETWEEN and returns it in upper case, or "" when none follows. Only
// PostgreSQL and the standard (generic or unselected) dialect have the
// keywords; elsewhere they are ordinary names. A name followed by AND is a
// bound, never the keyword.
func (p *Parser) parseBetweenSymmetry() string {
	word := ""
	switch {
	case p.isUnquotedWord("SYMMETRIC"):
		word = "SYMMETRIC"
	case p.isUnquotedWord("ASYMMETRIC"):
		word = "ASYMMETRIC"
	default:
		return ""
	}
	if !p.IsPostgreSQL() && !p.isGenericOrUnknownDialect() {
		return ""
	}
	if p.peekTypeAt(1) == models.TokenTypeAnd {
		return ""
	}
	p.advance()
	return word
}

// parseWordPredicate parses the predicates spelled with a word that cannot
// otherwise follow an operand, with the current token at the word: MySQL's
// "expr MEMBER OF (json_array)" and the row predicate
// "(a, b) OVERLAPS (c, d)" of PostgreSQL. It reports ok == false, consuming
// nothing, when the tokens are neither.
func (p *Parser) parseWordPredicate(left ast.Expression) (expr ast.Expression, ok bool, err error) {
	switch {
	case p.isUnquotedWord("MEMBER") && p.peekValueIs(1, "OF") && p.peekTypeAt(2) == models.TokenTypeLParen &&
		(p.IsMySQL() || p.isGenericOrUnknownDialect()):
		opPos := p.currentLocation()
		p.advance() // MEMBER
		p.advance() // OF
		parenPos := p.currentLocation()
		p.advance() // (
		arg, err := p.parseExpression()
		if err != nil {
			return nil, false, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, false, p.expectedError(")")
		}
		p.advance() // )
		return &ast.BinaryExpression{
			Left:     left,
			Operator: "MEMBER OF",
			Right:    &ast.ParenthesizedExpression{Expr: arg, Pos: parenPos},
			Pos:      opPos,
		}, true, nil

	case p.isUnquotedWord("OVERLAPS") && p.peekTypeAt(1) == models.TokenTypeLParen &&
		(p.IsPostgreSQL() || p.isGenericOrUnknownDialect()):
		if _, isRow := left.(*ast.TupleExpression); !isRow {
			return nil, false, nil
		}
		opPos := p.currentLocation()
		p.advance() // OVERLAPS
		right, err := p.parseBitwiseExpression(1)
		if err != nil {
			return nil, false, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse OVERLAPS operand: %v", err),
				p.currentLocation(),
				"",
			).WithCause(err)
		}
		return &ast.BinaryExpression{Left: left, Operator: "OVERLAPS", Right: right, Pos: opPos}, true, nil
	}
	return nil, false, nil
}

// parseDMLWhereCondition parses the condition after the WHERE of UPDATE and
// DELETE: an expression, or the positioned form CURRENT OF [GLOBAL] cursor.
// The positioned form is PostgreSQL's, SQL Server's and Oracle's (PL/SQL);
// MariaDB accepts the positioned form here only inside Oracle-mode body
// analysis. The top-level dialect gates are unchanged.
func (p *Parser) parseDMLWhereCondition() (ast.Expression, error) {
	if !p.isUnquotedWord("CURRENT") || !p.peekValueIs(1, "OF") ||
		p.scope != scopePLSQL && !p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.SQLServer, dialect.Oracle) {
		return p.parseExpression()
	}
	node := &ast.CurrentOfExpression{Pos: p.currentLocation()}
	p.advance() // CURRENT
	p.advance() // OF
	// GLOBAL is the keyword only when a cursor name follows it.
	if p.isUnquotedWord("GLOBAL") && (p.peekTypeAt(1) == models.TokenTypeIdentifier || p.peekTypeAt(1) == models.TokenTypeDoubleQuotedString) {
		node.Global = true
		p.advance()
	}
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("cursor name")
	}
	node.Cursor = p.currentToken.Token.Value
	node.Quoted = p.currentIdentQuote() != 0
	p.advance()
	return node, nil
}

// isSomeQuantifier reports whether the current token is the SOME quantifier
// (a synonym of ANY) followed by an opening parenthesis.
func (p *Parser) isSomeQuantifier() bool {
	return p.peekTypeAt(1) == models.TokenTypeLParen &&
		(p.currentToken.Token.Type == models.TokenTypeSome || equalsUpper(p.currentToken.Token.Value, "SOME"))
}

// parseQuantifiedComparison parses the quantifier part of "expr op ANY|ALL|SOME
// (...)": the current token is the quantifier. A subquery yields AnyExpression
// or AllExpression; any other argument (a placeholder, a column, ARRAY[...])
// yields AnyAllExpression. SOME is kept as AnyAllExpression with the SOME
// spelling so the formatter does not rewrite it.
func (p *Parser) parseQuantifiedComparison(left ast.Expression, operator string) (ast.Expression, error) {
	quantPos := p.currentLocation()
	var quantifier string
	switch {
	case p.isType(models.TokenTypeAny):
		quantifier = "ANY"
	case p.isType(models.TokenTypeAll):
		quantifier = "ALL"
	default:
		quantifier = "SOME"
	}
	if ast.IsSymbolicQuantified(operator) {
		p.formFlags |= sourceForms
	}
	p.advance() // Consume ANY/ALL/SOME

	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance() // Consume (

	isQuery := p.isSubqueryStart() ||
		(p.isType(models.TokenTypeValues) && p.valuesSubqueryAllowed(valuesInQuantified))
	if isQuery {
		lparenPos := quantPos
		var subquery ast.Statement
		var err error
		if p.isType(models.TokenTypeValues) {
			// ANY (VALUES (1), (2)) / MySQL ANY (VALUES ROW(1), ROW(2)).
			subquery, err = p.parseQueryExpression("VALUES")
		} else {
			subquery, err = p.parseSubquery()
		}
		if err != nil {
			return nil, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse %s subquery: %v", quantifier, err),
				p.currentLocation(),
				"",
			)
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		switch quantifier {
		case "ANY":
			return &ast.AnyExpression{Expr: left, Operator: operator, Subquery: subquery}, nil
		case "ALL":
			return &ast.AllExpression{Expr: left, Operator: operator, Subquery: subquery}, nil
		}
		return &ast.AnyAllExpression{
			Expr:       left,
			Operator:   operator,
			Quantifier: quantifier,
			Array:      &ast.SubqueryExpression{Subquery: subquery, Pos: lparenPos},
			Pos:        quantPos,
		}, nil
	}

	argLoc := p.currentLocation()
	argIsValues := p.isType(models.TokenTypeValues)
	arg, err := p.parseExpression()
	if err != nil {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("failed to parse %s argument: %v", quantifier, err),
			p.currentLocation(),
			"",
		).WithCause(err)
	}
	// Oracle (and the permissive default) also take a list of expressions:
	// x = ANY (1, 2, 3).
	if p.isType(models.TokenTypeComma) && (p.IsOracle() || p.isGenericOrUnknownDialect()) {
		// Oracle rejects a VALUES table constructor here (ORA-63813) and
		// origin/main rejected x = ANY (VALUES (1), (2)) under Oracle, so a
		// list that starts with VALUES(...) is not read as VALUES(1), (2).
		// The single-item x = ANY (VALUES(1)), which main accepted, still
		// parses as a function call.
		if argIsValues && p.IsOracle() {
			return nil, goerrors.UnsupportedFeatureError(
				fmt.Sprintf("a VALUES table constructor in %s (...) is not supported in %s", quantifier, p.dialect),
				argLoc,
				"",
			)
		}
		list := []ast.Expression{arg}
		for p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
			item, err := p.parseExpression()
			if err != nil {
				return nil, goerrors.InvalidSyntaxError(
					fmt.Sprintf("failed to parse %s argument: %v", quantifier, err),
					p.currentLocation(),
					"",
				).WithCause(err)
			}
			list = append(list, item)
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		return &ast.AnyAllExpression{
			Expr:       left,
			Operator:   operator,
			Quantifier: quantifier,
			List:       list,
			Pos:        quantPos,
		}, nil
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )
	return &ast.AnyAllExpression{
		Expr:       left,
		Operator:   operator,
		Quantifier: quantifier,
		Array:      arg,
		Pos:        quantPos,
	}, nil
}

// parseEscapeClause parses an optional "ESCAPE expr" after a LIKE-style
// pattern. It returns nil when no ESCAPE follows.
func (p *Parser) parseEscapeClause() (ast.Expression, error) {
	if p.currentToken.Token.Type != models.TokenTypeIdentifier || !equalsUpper(p.currentToken.Token.Value, "ESCAPE") {
		return nil, nil
	}
	p.advance() // Consume ESCAPE
	esc, err := p.parseBitwiseExpression(1)
	if err != nil {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("failed to parse ESCAPE character: %v", err),
			p.currentLocation(),
			"",
		).WithCause(err)
	}
	return esc, nil
}

// combinedComparison reports a comparison operator the tokenizer may split
// into several tokens that sits at the current token: the null-safe <=> of
// MySQL, MariaDB and ClickHouse (the tokens <= and >) and the == spelling of equality of
// SQLite and ClickHouse. Other dialects have neither (PostgreSQL's <=> is
// pgvector's distance operator, see bitwiseOperator). It returns the
// operator text and the number of tokens, or n == 0.
func (p *Parser) combinedComparison() (op string, n int) {
	switch p.currentToken.Token.Type {
	case models.TokenTypeLtEq:
		if p.hasNullSafeEq() && p.peekTypeAt(1) == models.TokenTypeGt && p.nextAdjacent(1) {
			return "<=>", 2
		}
	case models.TokenTypeEq:
		if p.hasDoubleEq() && p.peekTypeAt(1) == models.TokenTypeEq && p.nextAdjacent(1) {
			return "==", 2
		}
	case models.TokenTypeSpaceship:
		if p.hasNullSafeEq() {
			return "<=>", 1
		}
	case models.TokenTypeDoubleEq:
		if p.hasDoubleEq() {
			return "==", 1
		}
	}
	return "", 0
}

// hasNullSafeEq reports whether the dialect has the null-safe equality
// operator <=> (MySQL, MariaDB and ClickHouse).
func (p *Parser) hasNullSafeEq() bool {
	return p.isMySQLFamily() || p.IsClickHouse()
}

// hasDoubleEq reports whether the dialect spells equality == as well as =.
func (p *Parser) hasDoubleEq() bool {
	return p.IsSQLite() || p.IsClickHouse() || p.duckDB()
}

// postfixNullTest handles the PostgreSQL and SQLite postfix ISNULL / NOTNULL
// operators, which mean IS NULL and IS NOT NULL.
func (p *Parser) postfixNullTest(left ast.Expression) (ast.Expression, bool) {
	if p.currentToken.Token.Type != models.TokenTypeIdentifier || !(p.pgOperators() || p.IsSQLite()) {
		return nil, false
	}
	v := p.currentToken.Token.Value
	isNot := false
	switch {
	case equalsUpper(v, "ISNULL"):
	case equalsUpper(v, "NOTNULL"):
		isNot = true
	default:
		return nil, false
	}
	pos := p.currentLocation()
	p.advance()
	return &ast.BinaryExpression{
		Left:        left,
		Operator:    "IS NULL",
		Right:       &ast.LiteralValue{Value: nil, Type: "null"},
		Not:         isNot,
		PostfixNull: true,
		Pos:         pos,
	}, true
}
