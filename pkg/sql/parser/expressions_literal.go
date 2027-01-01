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

// Package parser - expressions_literal.go
// Primary expression parsing: literals, identifiers, qualified names, subqueries,
// and parenthesized expressions.

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Box the ten digit strings once for LiteralValue.Value. Each occurrence
// still gets its own mutable AST node, and no input or parser storage is kept.
var digitStrings = [...]any{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}

// parsePrimaryExpression parses a primary expression (literals, identifiers, function calls)
func (p *Parser) parsePrimaryExpression() (ast.Expression, error) {
	if p.currentToken.Token.Type == models.TokenTypeDollarQuotedString && p.isMySQLFamily() {
		return nil, p.mysqlDollarQuoteRefusal()
	}
	if p.currentToken.Token.Quote == 'U' {
		raw := p.currentToken.Token.Value
		// U&"..." names arrive as decoded quoted identifiers; only
		// U&'...' strings reach here.
		expr := &ast.UnicodeEscapeExpression{RawSQL: raw}
		p.advance()
		return expr, nil
	}

	// A plain identifier is the commonest operand (every column reference).
	// Only a few of the probes below can match one, so it takes its own path.
	if p.currentToken.Token.Type == models.TokenTypeIdentifier {
		return p.parseIdentifierPrimary()
	}
	// So is a quoted string literal (an operand of =, LIKE, ->, ||, a VALUES
	// row). Of the probes below only the introducer one (q'..', n'..', r'..'
	// ...) can match a quoted string token: the others want another token
	// type or an unquoted word (MySQL's BINARY reads any token with that
	// text and no quote, which a dollar-quoted string has). The literal case
	// further down takes the rest.
	if t := p.currentToken.Token.Type; (t == models.TokenTypeSingleQuotedString || t == models.TokenTypeString) &&
		p.currentToken.Token.Quote != 0 && !p.mayStartPrefixedString() {
		if p.bigQueryStrings() && isBigQueryLiteralChunk(p.peekTypeAt(1)) {
			return p.parseBigQueryLiteralChunks()
		}
		return p.parseStringLiteralExpr(), nil
	}
	if p.currentToken.Token.Type >= models.TokenRangeKeywordStart && p.sharedOperandName() {
		return p.parseSharedName()
	}
	if p.IsBigQuery() {
		switch p.currentToken.Token.Type {
		case models.TokenTypeSingleQuotedString, models.TokenTypeString, models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString:
			if isBigQueryLiteralChunk(p.peekTypeAt(1)) {
				return p.parseBigQueryLiteralChunks()
			}
		case models.TokenTypeWith:
			if p.peekTypeAt(1) == models.TokenTypeLParen {
				return p.parseBigQueryWith()
			}
		case models.TokenTypeRange:
			if p.peekTypeAt(1) == models.TokenTypeLt {
				return p.parseBigQueryRange()
			}
		case models.TokenTypeCollate:
			if p.peekTypeAt(1) == models.TokenTypeLParen {
				return p.parseBigQueryBareCall()
			}
		}
	}
	// Handle unary minus/plus (-6, -3.14, +x)
	if p.isType(models.TokenTypeMinus) || p.isType(models.TokenTypePlus) {
		unaryPos := p.currentLocation()
		var op ast.UnaryOperator
		if p.isType(models.TokenTypeMinus) {
			op = ast.Minus
		} else {
			op = ast.Plus
		}
		p.advance() // Consume -/+
		expr, err := p.parseUnaryOperand()
		if err != nil {
			return nil, err
		}
		return &ast.UnaryExpression{
			Operator: op,
			Expr:     expr,
			Pos:      unaryPos,
		}, nil
	}

	// Bitwise NOT (~a: MySQL, PostgreSQL, SQL Server, SQLite) and MySQL's !a,
	// a synonym of NOT with a higher precedence.
	if p.isType(models.TokenTypeTilde) || (p.isType(models.TokenTypeExclamationMark) && p.isMySQLFamily()) {
		if p.dialectTyped == dialect.PostgreSQL && !p.legacyShapes {
			return p.postgresPrefixExpression()
		}
		unaryPos := p.currentLocation()
		op := ast.PGBitwiseNot
		if p.isType(models.TokenTypeExclamationMark) {
			op = ast.BangNot
		}
		p.advance() // Consume ~ / !
		expr, err := p.parseUnaryOperand()
		if err != nil {
			return nil, err
		}
		return &ast.UnaryExpression{Operator: op, Expr: expr, Pos: unaryPos}, nil
	}

	if postgresPrefixTypes.has(p.currentToken.Token.Type) && p.dialectTyped == dialect.PostgreSQL {
		return p.postgresPrefixExpression()
	}

	// MySQL / MariaDB BINARY expr: casts the operand to a binary string.
	if p.isMySQLBinaryOperator() {
		return p.parseMySQLBinaryOperator()
	}

	// CONNECT BY: PRIOR is a prefix operator that binds to its operand, so
	// "PRIOR a + 1" is "(PRIOR a) + 1" (#783).
	if p.inConnectBy && p.isConnectByPrior() {
		return p.parseConnectByPrior()
	}

	if p.mayStartPrefixedString() {
		if lit, ok := p.parsePrefixedStringLiteral(); ok {
			return lit, nil
		}
	}

	if p.isType(models.TokenTypeCase) {
		// Handle CASE expressions (both simple and searched forms)
		return p.parseCaseExpression()
	}

	if p.isType(models.TokenTypeCast) {
		// Handle CAST(expr AS type) expressions
		return p.parseCastExpression()
	}

	// TRY_CAST(expr AS type) — Snowflake, SQL Server, BigQuery. Tokenized as
	// an identifier (the snowflake keyword table is not wired into the
	// tokenizer); detect by name when followed by '('.
	if (p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeKeyword)) &&
		len(p.currentToken.Token.Value) >= len("TRY_CAST") && strings.EqualFold(p.currentToken.Token.Value, "TRY_CAST") &&
		p.peekToken().Token.Type == models.TokenTypeLParen {
		return p.parseTryCastExpression()
	}

	// BigQuery SAFE_CAST(expr AS type).
	if (p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeKeyword)) &&
		len(p.currentToken.Token.Value) == len("SAFE_CAST") && p.peekToken().Token.Type == models.TokenTypeLParen &&
		p.isBigQuerySafeCast() {
		return p.parseSafeCastExpression()
	}

	if p.isType(models.TokenTypeInterval) {
		// Handle INTERVAL 'value' expressions
		return p.parseIntervalExpression()
	}

	if p.isType(models.TokenTypeArray) {
		// Handle ARRAY[...] or ARRAY(SELECT ...) constructor
		array, err := p.parseArrayConstructor()
		if err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeLBracket) {
			return p.parseArrayAccessExpression(array)
		}
		return array, nil
	}

	// ClickHouse / Snowflake array literal: [expr, expr, ...] without the
	// ARRAY keyword, optionally subscripted: [1, 2, 3][2]. Gated to those
	// dialects to avoid colliding with bracket-quoted names elsewhere.
	if p.isType(models.TokenTypeLBracket) && p.hasBracketArrayLiterals() {
		return p.parseBracketArrayPrimary()
	}

	// Snowflake object constant and ClickHouse map literal {'k': v, ...}.
	// ClickHouse reads the map literal only in the rows of INSERT ... VALUES;
	// in a query it is written map('k', v).
	if p.isType(models.TokenTypeLBrace) {
		switch {
		case p.dialect == string(keywords.DialectSnowflake) || (p.dialect == string(keywords.DialectClickHouse) && p.insertClause == insertClauseValues):
			return p.parseObjectLiteral()
		case p.isSharedEscape():
			return p.parseODBCEscape()
		}
	}

	// Handle MySQL VALUES(column) helper in ON DUPLICATE KEY UPDATE.
	// VALUES is normally a DML keyword, but inside ON DUPLICATE KEY UPDATE it acts
	// as a scalar function that returns the value that was attempted for insertion.
	// e.g.: INSERT INTO t (id, name) VALUES (1, 'Alice') ON DUPLICATE KEY UPDATE name=VALUES(name)
	if p.isType(models.TokenTypeValues) && p.peekToken().Token.Type == models.TokenTypeLParen {
		valuesPos := p.currentLocation()
		p.advance() // Consume VALUES
		funcCall, err := p.parseFunctionCall("VALUES")
		if err != nil {
			return nil, err
		}
		if funcCall.Pos.IsZero() {
			funcCall.Pos = valuesPos
		}
		return funcCall, nil
	}

	// Handle keywords that can be used as function names (IF, REPLACE, FIRST, LAST, etc.)
	if (p.isType(models.TokenTypeIf) || p.isType(models.TokenTypeReplace) ||
		p.isType(models.TokenTypeFirst) || p.isType(models.TokenTypeLast)) && p.peekToken().Token.Type == models.TokenTypeLParen {
		kwPos := p.currentLocation()
		identName := p.currentToken.Token.Value
		p.advance()
		funcCall, err := p.parseFunctionCall(identName)
		if err != nil {
			return nil, err
		}
		if funcCall.Pos.IsZero() {
			funcCall.Pos = kwPos
		}
		return funcCall, nil
	}

	// EXTRACT(field FROM source) — SQL standard date/time extraction.
	// Tokenized as an identifier; detect by name when followed by '('.
	if (p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeKeyword)) &&
		len(p.currentToken.Token.Value) >= len("EXTRACT") && strings.EqualFold(p.currentToken.Token.Value, "EXTRACT") &&
		p.peekToken().Token.Type == models.TokenTypeLParen {
		return p.parseExtractExpression()
	}

	// Oracle/MariaDB pseudo-columns: ROWNUM, ROWID, LEVEL, SYSDATE, SYSTIMESTAMP.
	// These are tokenized as keywords but act as column-like expressions.
	// We return them as zero-argument FunctionCall nodes so that implicit
	// aliasing works naturally (SELECT ROWNUM rn → AliasedExpression) and
	// they don't collide with the bare-Identifier alias guard.
	if p.isType(models.TokenTypeKeyword) && p.isOraclePseudoColumn() {
		identPos := p.currentLocation()
		identName := p.currentToken.Token.Value
		p.advance()
		// SYSDATE() / SYSTIMESTAMP() — some drivers allow parens
		if p.isType(models.TokenTypeLParen) {
			funcCall, err := p.parseFunctionCall(identName)
			if err != nil {
				return nil, err
			}
			if funcCall.Pos.IsZero() {
				funcCall.Pos = identPos
			}
			return funcCall, nil
		}
		return &ast.FunctionCall{Name: identName, Pos: identPos}, nil
	}

	// Literals. They come before the identifier case, whose condition
	// (identifier, keyword column name, non-reserved keyword) and the "*"
	// case below never hold for a literal token, so that no keyword probe
	// runs for a literal.
	if p.isType(models.TokenTypeDoubleQuotedString) && p.dialectTyped.IsMySQLFamily() && p.mysqlMariaDBStringPieceAt(1) {
		return p.parseStringLiteralExpr(), nil
	}
	if p.isStringLiteral() {
		// Handle string literals
		return p.parseStringLiteralExpr(), nil
	}

	if p.isNumericLiteral() {
		// Handle numeric literals (int or float)
		value := p.currentToken.Token.Value
		p.advance()
		if len(value) == 1 && value[0] >= '0' && value[0] <= '9' {
			return &ast.LiteralValue{Value: digitStrings[value[0]-'0'], Type: "int"}, nil
		}
		if len(value) > 2 && value[0] == '0' && value[1] > '9' && p.dialectTyped == dialect.PostgreSQL {
			p.markPostgreSQLForm() // 0o17, 0x_FF
		}
		return &ast.LiteralValue{Value: value, Type: numericLiteralType(value)}, nil
	}

	if p.isBooleanLiteral() {
		// Handle boolean literals (uses O(1) switch instead of O(n) isAnyType)
		value := p.currentToken.Token.Value
		p.advance()
		return &ast.LiteralValue{Value: value, Type: "bool"}, nil
	}

	if width := p.oracleTriggerFieldWidth(); width != 0 {
		return p.oracleTriggerField(width), nil
	}
	if p.isType(models.TokenTypePlaceholder) {
		// Handle SQL placeholders (e.g., $1, $2 for PostgreSQL; @param for
		// SQL Server; ? for MySQL/MariaDB/SQLite; :1, :name for Oracle)
		value := p.currentToken.Token.Value
		pos := p.currentLocation()
		p.advance()
		if p.IsSQLServer() && p.isType(models.TokenTypePeriod) && strings.EqualFold(value, "$PARTITION") {
			return p.parsePartitionFunction(value, pos)
		}
		if p.IsSQLServer() && isMoneyPrefix(value) && p.peekMoneyFraction() {
			// SQL Server money literal $5.00: the tokenizer reads "$5" as a
			// placeholder and ".00" as a separate number.
			p.advance() // Consume .
			value += "." + p.currentToken.Token.Value
			p.advance() // Consume the fraction
			return &ast.LiteralValue{Value: value, Type: "money"}, nil
		}
		ph := ast.NewPlaceholder(value, pos)
		if p.isType(models.TokenTypeLBracket) && p.sharedFieldBase(ph) {
			return p.parseArrayAccessExpression(ph)
		}
		// MySQL user-variable assignment: @rownum := @rownum + 1
		if p.isVariableAssignment() && isUserVariable(ph) {
			return p.parseVariableAssignment(ph)
		}
		return ph, nil
	}

	if p.isType(models.TokenTypeNull) {
		// Handle NULL literal
		p.advance()
		return &ast.LiteralValue{Value: nil, Type: "null"}, nil
	}

	if p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeDoubleQuotedString) || p.isKeywordColumnName() || ((p.dialect == string(keywords.DialectSQLServer) || p.dialect == string(keywords.DialectClickHouse)) && p.isNonReservedKeyword()) || p.isClickHouseExplain(p.currentToken.Token.Type) {
		return p.parseIdentifierPrimary()
	}

	if p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul) {
		// Handle asterisk (e.g., in COUNT(*) or SELECT *).
		// Both TokenTypeAsterisk and TokenTypeMul represent '*' from the tokenizer.
		p.advance()
		return &ast.Identifier{Name: "*"}, nil
	}

	if p.isType(models.TokenTypeLParen) {
		// Handle parenthesized expression or subquery
		parenPos := p.currentLocation()
		p.advance() // Consume (

		// Check if this is a subquery (starts with SELECT or WITH, or a
		// MySQL / MariaDB table value constructor)
		if p.isSubqueryStart() || p.isScalarValuesSubquery() || p.isClickHouseExplain(p.currentToken.Token.Type) {
			// Parse subquery
			subquery, err := p.parseScalarQuery()
			if err != nil {
				return nil, goerrors.InvalidSyntaxError(
					fmt.Sprintf("failed to parse subquery: %v", err),
					p.currentLocation(),
					"",
				)
			}
			// Expect closing parenthesis
			if !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError(")")
			}
			p.advance() // Consume )
			return p.parseCompositeIndirection(&ast.SubqueryExpression{Subquery: subquery, Pos: parenPos})
		}

		if p.isType(models.TokenTypeRParen) && p.dialectTyped == dialect.ClickHouse {
			return p.parseClickHouseEmptyTuple()
		}
		// Regular parenthesized expression - could be tuple (a, b, c) or single (expr)
		expr, err := p.parseExpression()
		if err == nil && p.isType(models.TokenTypeAs) && p.dialectTyped == dialect.ClickHouse {
			expr, err = p.parseClickHouseExpressionAlias(expr)
		}
		if err != nil {
			return nil, err
		}

		// Check if this is a tuple (has comma after first expression)
		if p.isType(models.TokenTypeComma) {
			if p.dialectTyped == dialect.ClickHouse {
				return p.parseClickHouseTuple(expr)
			}
			// This is a tuple expression (col1, col2, ...)
			tuple := ast.GetTupleExpression()
			p.noteExprDraw(tuple)
			tuple.Expressions = append(tuple.Expressions, expr)

			for p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				nextExpr, err := p.parseExpression()
				if err != nil {
					return nil, err
				}
				tuple.Expressions = append(tuple.Expressions, nextExpr)
			}

			if !p.isType(models.TokenTypeRParen) {
				return p.finishLambdaParameters(tuple, parenPos)
			}
			p.advance() // Consume )
			return p.parseCompositeIndirection(tuple)
		}

		// Expect closing parenthesis for single expression
		if !p.isType(models.TokenTypeRParen) {
			return p.finishLambdaParameters(expr, parenPos)
		}
		p.advance() // Consume )

		// Preserve grouping for a single parenthesized expression. Without this
		// node the parentheses are dropped and AND/OR precedence changes on
		// re-render, e.g. `(a OR b) AND c` → `a OR b AND c` (see #519).
		// Keep the wrapper before subscripts too: `(a)[1].c` must not become
		// `a[1].c`, and `(a + b)[1]` must retain its operand grouping.
		if p.dialectTyped == dialect.Oracle && p.coverageOracleDatetimeDifferenceAhead() {
			return p.parseCoverageOracleDatetimeDifference(expr, parenPos)
		}
		return p.parseCompositeIndirection(&ast.ParenthesizedExpression{Expr: expr, Pos: parenPos})
	}

	if p.isType(models.TokenTypeExists) {
		// Handle EXISTS (subquery)
		existsPos := p.currentLocation()
		p.advance() // Consume EXISTS

		// Expect opening parenthesis
		if !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("(")
		}
		p.advance() // Consume (

		// Parse the subquery
		subquery, err := p.subqueryBody(p.dialectTyped.WrappedExists())
		if err != nil {
			return nil, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse EXISTS subquery: %v", err),
				p.currentLocation(),
				"",
			)
		}

		// Expect closing parenthesis
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )

		return &ast.ExistsExpression{Subquery: subquery, Pos: existsPos}, nil
	}

	if p.isType(models.TokenTypeNot) {
		// Handle NOT expression (NOT EXISTS, NOT boolean)
		notPos := p.currentLocation()
		p.advance() // Consume NOT

		if p.isType(models.TokenTypeExists) {
			// NOT EXISTS (subquery)
			existsPos := p.currentLocation()
			p.advance() // Consume EXISTS

			if !p.isType(models.TokenTypeLParen) {
				return nil, p.expectedError("(")
			}
			p.advance() // Consume (

			subquery, err := p.subqueryBody(p.dialectTyped.WrappedExists())
			if err != nil {
				return nil, goerrors.InvalidSyntaxError(
					fmt.Sprintf("failed to parse NOT EXISTS subquery: %v", err),
					p.currentLocation(),
					"",
				)
			}

			if !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError(")")
			}
			p.advance() // Consume )

			// Return NOT EXISTS as a BinaryExpression with NOT flag
			return &ast.BinaryExpression{
				Left:     &ast.ExistsExpression{Subquery: subquery, Pos: existsPos},
				Operator: "NOT",
				Right:    nil,
				Not:      true,
				Pos:      notPos,
			}, nil
		}

		// NOT followed by other expression (boolean negation)
		// Parse at comparison level for proper precedence: NOT (a > b), NOT active
		expr, err := p.parseNotOperand()
		if err != nil {
			return nil, err
		}
		return &ast.UnaryExpression{
			Operator: ast.Not,
			Expr:     expr,
			Pos:      notPos,
		}, nil
	}

	if expr, err := p.parsePrimaryFallback(); expr != nil || err != nil {
		return expr, err
	}
	return nil, p.errUnexpectedPrimary()
}

// isConnectByPrior reports whether the current token is the PRIOR operator
// rather than a column that happens to be named prior.
func (p *Parser) isConnectByPrior() bool {
	// Only a bare word counts: a string literal 'prior' or a quoted
	// identifier "PRIOR" is an ordinary operand.
	if p.currentToken.Token.Quote != 0 ||
		!(p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeKeyword)) ||
		!strings.EqualFold(p.currentToken.Token.Value, "PRIOR") {
		return false
	}
	switch p.peekToken().Token.Type {
	case models.TokenTypeEq, models.TokenTypeNeq, models.TokenTypeLt, models.TokenTypeGt,
		models.TokenTypeLtEq, models.TokenTypeGtEq, models.TokenTypeDot,
		models.TokenTypeRParen, models.TokenTypeComma, models.TokenTypeSemicolon,
		models.TokenTypeEOF:
		return false
	}
	return true
}

// parseUnaryOperand parses the operand of a unary minus or plus one recursion
// level deeper, so a long run of prefix operators is bounded by
// MaxRecursionDepth like nested parentheses are.
func (p *Parser) parseUnaryOperand() (ast.Expression, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	// A :: cast binds tighter than a prefix sign: -a::int is -(a::int).
	if p.legacyShapes {
		return p.parsePrimaryExpression()
	}
	return p.parsePrimaryWithCasts()
}

// parseNotOperand parses the operand of a boolean NOT one recursion level
// deeper, so a long run of NOT keywords is bounded by MaxRecursionDepth.
func (p *Parser) parseNotOperand() (ast.Expression, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	operand, err := p.parseComparisonExpression()
	if err == nil && p.duckDB() && p.isType(models.TokenTypeArrow) {
		return p.parseDuckDBArrowTail(operand)
	}
	return operand, err
}

// subqueryBody parses a nested subquery (SELECT or WITH statement), such as
// an IN/EXISTS/scalar subquery. Expects current token to be SELECT or WITH.
// A nested scope never ends at a DML RETURNING clause, so the INSERT-source
// RETURNING stop is cleared for its duration (#610).
func (p *Parser) subqueryBody(wrapped bool) (ast.Statement, error) {
	prev := p.dmlReturning
	p.dmlReturning = false
	// PRIOR is not valid inside a subquery of a CONNECT BY condition.
	prevConnectBy := p.inConnectBy
	p.inConnectBy = false
	prevClause := p.insertClause
	if prevClause == insertClauseOnDuplicate {
		p.insertClause = insertClauseNone
	}
	defer func() { p.dmlReturning = prev; p.inConnectBy = prevConnectBy; p.insertClause = prevClause }()
	if wrapped && p.isType(models.TokenTypeLParen) && p.parenOpensQueryExpression() {
		return p.parseQueryExpression("SELECT or WITH inside parentheses")
	}
	return p.parseQuerySource()
}

// parseQuerySource parses a SELECT or WITH statement without changing the
// DML RETURNING context.
func (p *Parser) parseQuerySource() (ast.Statement, error) {
	if p.duckDB() && !p.isType(models.TokenTypeValues) {
		return p.parseDuckDBQuery()
	}
	if p.isType(models.TokenTypeWith) {
		// WITH statement handles its own token consumption
		return p.finishNestedQuerySettings(p.parseWithStatement())
	}

	if p.isType(models.TokenTypeSelect) {
		p.advance() // Consume SELECT
		return p.finishNestedQuerySettings(p.parseSelectWithSetOperations())
	}

	if p.isFromQueryStart() {
		return p.parseFromQuery()
	}
	if p.isType(models.TokenTypeTable) && p.dialectTyped.SupportsTableQuery(false) {
		return p.parseMySQLMariaDBTableQuery(false)
	}

	// A table value constructor is a query too: EXISTS (VALUES (1)),
	// x IN (VALUES (1), (2)), x = ANY (VALUES ROW(1)).
	if p.isType(models.TokenTypeValues) && p.valuesSubqueryAllowed(valuesInQuery) {
		return p.parseValuesSubquery()
	}

	return nil, goerrors.ExpectedTokenError(
		"SELECT or WITH",
		p.currentToken.Token.Type.String(),
		p.currentLocation(),
		"",
	)
}

// isScalarValuesSubquery reports whether the VALUES at the current token,
// right after "(", starts a table value constructor used as a scalar or row
// subquery: SELECT (VALUES (1)) on MariaDB, SELECT (VALUES ROW(1)) on MySQL.
// Both engines read it so (checked on MariaDB 11.8 and MySQL 8.4), except in
// ON DUPLICATE KEY UPDATE, where (VALUES(col)) is the function that names
// the new row. Other dialects keep main's reading of VALUES(...) as a
// function call here. So does an empty first row, (VALUES()) or
// (VALUES(), (1)): no engine has an empty row (MariaDB 11.8: ERROR 4141),
// and v1.18.2 accepted it as the function call VALUES().
func (p *Parser) isScalarValuesSubquery() bool {
	return p.isType(models.TokenTypeValues) && p.insertClause != insertClauseOnDuplicate && p.isMySQLFamily() &&
		!(p.peekTypeAt(1) == models.TokenTypeLParen && p.peekTypeAt(2) == models.TokenTypeRParen) &&
		p.valuesSubqueryAllowed(valuesInQuery) && p.valuesRowsAhead()
}

// valuesContext names where a VALUES table constructor is read as a
// subquery; the engines differ per context.
type valuesContext uint8

const (
	valuesInQuery      valuesContext = iota // EXISTS (VALUES ...), (VALUES ...) and other query positions
	valuesInList                            // x IN (VALUES ...)
	valuesInQuantified                      // x = ANY | ALL | SOME (VALUES ...)
)

// valuesSubqueryAllowed reports whether a VALUES table constructor is read as
// a subquery in context ctx. The sets were checked against the engines:
//
//   - EXISTS (VALUES ...): PostgreSQL, MySQL (VALUES ROW(...)), MariaDB and
//     SQLite; Oracle, SQL Server and ClickHouse reject it.
//   - IN (VALUES ...): the same plus ClickHouse. Elsewhere the parser keeps
//     main's reading of VALUES(...) as a function call.
//   - ANY / ALL (VALUES ...): PostgreSQL, MySQL, MariaDB and ClickHouse;
//     SQLite has no quantified comparison.
//
// SQL Server, Snowflake, BigQuery and Redshift accept VALUES only in FROM or
// INSERT, so they never read it as a subquery here. Oracle 23ai rejects a
// table value constructor in these positions (ORA-63813), and origin/main
// rejected x = ANY (VALUES (1), (2)) under Oracle, so Oracle keeps main's
// reading too: x IN (VALUES (1), (2)) and x = ANY (VALUES (1)) still parse
// there with VALUES(...) as a function call, as main accepted them.
//
// MySQL writes each row of a table value constructor as ROW(...), so there
// VALUES is a subquery only when ROW( follows. Without it (x IN (VALUES (1),
// (2)), x = SOME (VALUES (1))) the parser keeps v1.18's reading of VALUES(...)
// as a function call, which is what origin/main accepted.
func (p *Parser) valuesSubqueryAllowed(ctx valuesContext) bool {
	if p.legacyShapes {
		return false
	}
	if p.IsMySQL() && !(p.peekValueIs(1, "ROW") && p.peekTypeAt(2) == models.TokenTypeLParen) {
		return false
	}
	switch ctx {
	case valuesInList:
		return p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.MySQL, dialect.MariaDB,
			dialect.SQLite, dialect.ClickHouse, dialect.DuckDB) && p.valuesRowsAhead()
	case valuesInQuantified:
		return p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.MySQL, dialect.MariaDB,
			dialect.ClickHouse, dialect.DuckDB)
	}
	return p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.MySQL, dialect.MariaDB, dialect.SQLite, dialect.DuckDB)
}

// valuesRowsAhead reports whether the VALUES at the current token starts a
// table value constructor that runs to the end of its enclosing parenthesis:
// a comma-separated list of parenthesised rows (or MySQL ROW(...) rows)
// followed by ")" or by a set operation or ORDER BY / LIMIT / OFFSET / FETCH.
// Anything else, as in x IN (VALUES(a), b) or x IN (VALUES(a) + 1), keeps
// v1.18's reading of VALUES(...) as a function call (MySQL's VALUES(col) in
// ON DUPLICATE KEY UPDATE), which origin/main accepted in every dialect.
// VALUES not followed by "(" is left to the table constructor parser. It
// consumes nothing and runs only for VALUES directly inside IN (...).
func (p *Parser) valuesRowsAhead() bool {
	i := 1
	if p.tokenAt(i).Token.Type != models.TokenTypeLParen {
		return true
	}
	for {
		if i = p.skipParenGroupAt(i); i < 0 {
			return true // unbalanced: let the constructor parser report it
		}
		switch p.tokenAt(i).Token.Type {
		case models.TokenTypeRParen, models.TokenTypeUnion, models.TokenTypeExcept,
			models.TokenTypeIntersect, models.TokenTypeOrder, models.TokenTypeLimit,
			models.TokenTypeOffset, models.TokenTypeFetch:
			return true
		case models.TokenTypeComma:
			i++
			if equalsUpper(p.tokenAt(i).Token.Value, "ROW") && p.tokenAt(i+1).Token.Type == models.TokenTypeLParen {
				i++
			}
			if p.tokenAt(i).Token.Type != models.TokenTypeLParen {
				return false
			}
		default:
			return false
		}
	}
}

// skipParenGroupAt returns the offset just past the parenthesised group that
// opens at offset i from the current token, or -1 if it is not closed.
func (p *Parser) skipParenGroupAt(i int) int {
	depth := 0
	for ; ; i++ {
		switch p.tokenAt(i).Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
			if depth == 0 {
				return i + 1
			}
		case models.TokenTypeEOF: // also past the end of input
			return -1
		}
	}
}

// parseValuesSubquery parses a VALUES table constructor, and any set
// operation that follows it, as a subquery; the current token is VALUES.
func (p *Parser) parseValuesSubquery() (ast.Statement, error) {
	prev := p.dmlReturning
	p.dmlReturning = false
	prevConnectBy := p.inConnectBy
	p.inConnectBy = false
	prevClause := p.insertClause
	if prevClause == insertClauseOnDuplicate {
		p.insertClause = insertClauseNone
	}
	defer func() { p.dmlReturning = prev; p.inConnectBy = prevConnectBy; p.insertClause = prevClause }()
	v, err := p.parseValuesQuery()
	if err != nil {
		return nil, err
	}
	return p.parseSetOperationChain(v, false)
}

// maxColumnRefParts caps the number of dot-separated parts in a column
// reference. Five covers the longest form any supported dialect accepts
// (SQL Server server.database.schema.table.column).
const maxColumnRefParts = 5

// parseMultiPartColumnRef continues a qualified column reference whose first
// two parts are already in ident (Table, Name) and whose current token is the
// third '.'. The parts are collected and joined once, so the cost is linear in
// the input, and references longer than maxColumnRefParts are rejected.
func (p *Parser) parseMultiPartColumnRef(ident *ast.Identifier) error {
	var parts [maxColumnRefParts]string
	parts[0], parts[1] = ident.Table, ident.Name
	n := 2
	lastQuoted := ident.Quoted
	for p.isType(models.TokenTypePeriod) && !p.clickHouseValueAccess() {
		if p.duckDB() && n == maxColumnRefParts {
			return nil // parseDuckDBOperand reads the rest as struct fields and calls
		}
		p.advance() // Consume .
		if n == maxColumnRefParts {
			return goerrors.InvalidSyntaxError(
				fmt.Sprintf("qualified column reference has more than %d parts", maxColumnRefParts),
				p.currentLocation(),
				"",
			)
		}
		switch {
		case p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul):
			parts[n] = "*"
			lastQuoted = false
			ident.Quotes = p.appendBarePart(ident.Quotes)
			n++
			p.advance()
			if p.isType(models.TokenTypePeriod) {
				return p.expectedError("end of qualified name after *")
			}
		case p.isQualifiedNamePart():
			parts[n] = p.currentToken.Token.Value
			q := p.digitLeadingQuote(parts[n], p.currentIdentQuote())
			lastQuoted = q == '"'
			if q != 0 {
				ident.QuoteStyle = q
			}
			if ident.Quotes != 0 || p.nameQuoteRelevant(q) {
				ident.Quotes = p.appendNamePartQuoted(ident.Quotes, q)
			}
			if ident.Quotes == 0 && p.isBareKeywordName() {
				ident.Quotes = ident.Quotes.WithBareHash(true)
			}
			n++
			p.advance()
		default:
			return goerrors.InvalidSyntaxError(
				"expected column name or * after table qualifier (use db.table.column or db.table.*)",
				p.currentLocation(),
				"",
			)
		}
	}
	ident.Table = strings.Join(parts[:n-1], ".")
	ident.Name = parts[n-1]
	ident.Quoted = lastQuoted
	return nil
}

// isQualifiedNamePart reports whether the current token can follow a '.' in a
// qualified column reference: an identifier, a non-reserved keyword (t.KEY,
// schema.INDEX), or - in ClickHouse - a numeric tuple element (d.1).
func (p *Parser) isQualifiedNamePart() bool {
	t := p.currentToken.Token.Type
	return t == models.TokenTypeIdentifier || p.isQualifiedNameWord()
}

// isQualifiedNameWord is isQualifiedNamePart for a token that is no plain identifier.
//
//go:noinline
func (p *Parser) isQualifiedNameWord() bool {
	return p.isIdentifier() || p.isNonReservedKeyword() || p.isKeywordColumnName() ||
		(p.isMySQLFamily() && p.isType(models.TokenTypeRow)) || // t.row: any word follows a dot
		(p.duckDB() && p.isWordToken()) ||
		(p.dialectTyped == dialect.ClickHouse && (p.isNumericLiteral() || p.isFieldLabelWord())) ||
		p.isSnowflakePositionalColumn() || p.sharedColumnWord() || p.isNamePartWord()
}

// mysqlDollarQuoteRefusal rejects $$..$$ as a value in MySQL and MariaDB. It
// delimits only a routine body there (MySQL JavaScript programs); elsewhere
// $$x$$ is at most a column name (MariaDB, MySQL 8.0), never the string x.
// https://dev.mysql.com/doc/refman/8.4/en/identifiers.html
// https://mariadb.com/docs/server/reference/sql-structure/sql-language-structure/identifier-names
func (p *Parser) mysqlDollarQuoteRefusal() error {
	return goerrors.InvalidSyntaxError(
		"dollar quoting is not a string literal in "+p.dialect,
		p.currentLocation(),
		"",
	).WithHint("write a string as '...' and a name that holds $ between backticks")
}

// isMySQLBinaryOperator reports whether the current token is the BINARY prefix
// operator of MySQL and MariaDB: BINARY followed by a string literal or a
// name, as in "BINARY 'a'" or "BINARY name". BINARY( is the BINARY function.
// The length screen inlines into parsePrimaryExpression.
func (p *Parser) isMySQLBinaryOperator() bool {
	return len(p.currentToken.Token.Value) == len("BINARY") && p.isMySQLBinaryOperatorAt()
}

// isMySQLBinaryOperatorAt is isMySQLBinaryOperator past the length screen.
func (p *Parser) isMySQLBinaryOperatorAt() bool {
	if v := p.currentToken.Token.Value; len(v) != len("BINARY") || p.currentToken.Token.Quote != 0 ||
		p.currentToken.Token.Type == models.TokenTypeDollarQuotedString || !p.isMySQLFamily() || !equalsUpper(v, "BINARY") {
		return false
	}
	next := p.peekToken().Token
	switch next.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeNumber:
		return true
	case models.TokenTypeIdentifier:
		return next.Quote != 0 || !equalsUpper(next.Value, "AS")
	}
	return false
}

// parseOtherOperatorOperand parses the operand of a PostgreSQL prefix operator
// of the "any other operator" class: an additive expression, one recursion
// level deeper.
func (p *Parser) parseOtherOperatorOperand() (ast.Expression, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	return p.parseAdditiveExpression()
}

// isMoneyPrefix reports whether a placeholder token is "$" followed by digits,
// the start of a SQL Server money literal.
func isMoneyPrefix(v string) bool {
	if len(v) < 2 || v[0] != '$' {
		return false
	}
	for i := 1; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// peekMoneyFraction reports whether the current token is a '.' that is
// followed, without a gap, by a number made of digits only: the fraction of a
// money literal such as $5.00.
func (p *Parser) peekMoneyFraction() bool {
	if !p.isType(models.TokenTypePeriod) {
		return false
	}
	next := p.peekToken()
	if next.Token.Type != models.TokenTypeNumber || !p.nextAdjacent(1) {
		return false
	}
	for i := 0; i < len(next.Token.Value); i++ {
		if next.Token.Value[i] < '0' || next.Token.Value[i] > '9' {
			return false
		}
	}
	return true
}

// parseObjectLiteral parses a Snowflake object constant {'k': v, ...}; the
// current token is the opening brace.
func (p *Parser) parseObjectLiteral() (ast.Expression, error) {
	obj := &ast.ObjectLiteral{Pos: p.currentLocation(), JSON: p.IsOracle()}
	p.advance() // Consume {
	if p.isAnyType(models.TokenTypeMul, models.TokenTypeAsterisk) {
		return p.parseSnowflakeObjectStar(obj)
	}
	if p.isType(models.TokenTypeRBrace) {
		p.advance()
		return obj, nil
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	for {
		// The key is a string constant; parsing a full expression would read
		// 'k': v as a variant path k:v.
		key, err := p.parsePrimaryExpression()
		if err != nil {
			return nil, err
		}
		if p.coverageQualifiedObjectStar(key) {
			return p.parseCoverageObjectWildcard(obj, key)
		}
		if !p.isType(models.TokenTypeColon) {
			return nil, p.expectedError(": after object key")
		}
		p.advance() // Consume :
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		obj.Entries = append(obj.Entries, ast.ObjectEntry{Key: key, Value: value})
		if p.isType(models.TokenTypeComma) {
			p.advance()
			continue
		}
		break
	}
	if !p.isType(models.TokenTypeRBrace) {
		return nil, p.expectedError("} to close the object constant")
	}
	p.advance() // Consume }
	return obj, nil
}

// digitLeadingQuote returns quote, or a backtick when quote is zero and
// name starts with a digit in MySQL, ClickHouse or a BigQuery path and
// the dialect-neutral renderer must delimit them with the MySQL delimiter,
// since "1col" is a string literal in MySQL's default mode.
func (p *Parser) digitLeadingQuote(name string, quote rune) rune {
	if quote == 0 && name != "" && name[0] >= '0' && name[0] <= '9' && (p.isMySQLFamily() || p.dialectTyped == dialect.BigQuery || p.dialectTyped == dialect.ClickHouse && p.isType(models.TokenTypeIdentifier)) {
		return '`'
	}
	return quote
}

// parseMySQLBinaryOperator parses MySQL / MariaDB BINARY expr; the current
// token is BINARY (see isMySQLBinaryOperator).
func (p *Parser) parseMySQLBinaryOperator() (ast.Expression, error) {
	unaryPos := p.currentLocation()
	p.advance() // Consume BINARY
	expr, err := p.parseUnaryOperand()
	if err != nil {
		return nil, err
	}
	return &ast.UnaryExpression{Operator: ast.MySQLBinary, Expr: expr, Pos: unaryPos}, nil
}

// parseConnectByPrior parses PRIOR operand inside CONNECT BY; PRIOR binds to
// its operand, so "PRIOR a + 1" is "(PRIOR a) + 1" (#783).
func (p *Parser) parseConnectByPrior() (ast.Expression, error) {
	priorPos := p.currentLocation()
	p.advance() // Consume PRIOR
	operand, err := p.parseUnaryOperand()
	if err != nil {
		return nil, err
	}
	return &ast.UnaryExpression{Operator: ast.Prior, Expr: operand, Pos: priorPos}, nil
}

// parseIdentifierPrimary parses an operand that starts with a name: an
// identifier, a double-quoted name or a keyword usable as a column name. It
// covers typed literals (DATE '..'), function calls, qualified names
// (t.c, t.*) and subscripts.
//
// parsePrimaryExpression calls it first thing for a TokenTypeIdentifier
// token, the commonest operand, so it first runs, in the same order, the
// probes of parsePrimaryExpression that can match such a token; every other
// probe there tests for a different token type. For the other tokens it is
// reached after those probes already failed, and they would fail again.
func (p *Parser) parseIdentifierPrimary() (ast.Expression, error) {
	if p.currentToken.Token.Type == models.TokenTypeIdentifier {
		if expr, ok, err := p.parseIdentifierLedForm(); ok {
			return expr, err
		}
	}
	// Handle identifiers and function calls
	// Double-quoted strings are treated as identifiers in SQL (e.g., "column_name")
	// Non-reserved keywords (TARGET, SOURCE, etc.) can also be used as identifiers
	// Typed literal: DATE '2024-01-01', inet '10.0.0.1' (PostgreSQL).
	if p.nextMayEndTypedLiteral() {
		if p.isTypedLiteralStart() {
			return p.parseTypedLiteral(), nil
		}
	} else if n := len(p.currentToken.Token.Value); (n == 4 || n == 9) && p.zoneLiteralHead() {
		// The length screen (TIME, TIMESTAMP) keeps the call off the path
		// of every other name.
		if n := p.timeZoneLiteralLen(); n > 0 {
			return p.parseZoneTypedLiteral(n), nil
		}
	}
	if len(p.currentToken.Token.Value) == len("PREVIOUS") && p.isPreviousValueFor() {
		return p.parseNextValueFor()
	}
	if len(p.currentToken.Token.Value) == len("APPROXIMATE") && p.isApproximateAggregate() {
		return p.parseApproximateAggregate()
	}
	// Oracle CONNECT_BY_ROOT expr, and PRIOR expr in the select list.
	if p.isHierarchicalOperator() {
		return p.parseHierarchicalOperator()
	}

	identPos, identStart := p.currentLocation(), p.currentPos
	identName := p.currentToken.Token.Value
	identQuote := p.digitLeadingQuote(identName, p.currentIdentQuote())
	var identQuotes ast.NameQuote
	if p.nameQuoteRelevant(identQuote) {
		identQuotes = p.appendNamePartQuoted(0, identQuote)
	}
	p.advance()
	if identQuote == '"' && !p.isType(models.TokenTypePeriod) && !p.isType(models.TokenTypeLParen) && p.doubleQuoteMayBeString() {
		// "gold" alone, as a value: in these dialects a double-quoted token
		// is a string unless a column of that name exists (SQLite) or
		// ANSI_QUOTES is set (MySQL), so writing it bare would turn the
		// string into a column reference.
		identQuotes = identQuotes.WithPart(0).WithStyle('"')
	}

	// BigQuery typed struct constructor: STRUCT<x INT64>(1).
	if p.isType(models.TokenTypeLt) && p.isBigQueryStruct(identName) {
		return p.parseBigQueryTypedStruct(identName, identPos)
	}

	// STRUCT<>(..): the lexer reads "<>" as one operator, but it is an
	// empty field list, which BigQuery rejects.
	if p.isType(models.TokenTypeNeq) && p.peekToken().Token.Type == models.TokenTypeLParen && p.isBigQueryStruct(identName) {
		return nil, p.expectedError("STRUCT field types between < and >")
	}

	var link string // f@remote_db(1)
	if p.isType(models.TokenTypePlaceholder) {
		link = p.parseOracleCallLink()
	}

	// Check for function call (identifier followed by parentheses)
	if p.isType(models.TokenTypeLParen) {
		// Oracle outer-join marker: col(+)
		if p.isOuterJoinMarker() {
			return p.parseOuterJoinMarker(&ast.Identifier{Name: identName, Pos: identPos, Quoted: identQuote == '"', QuoteStyle: identQuote, Quotes: identQuotes}), nil
		}
		if len(identName) == 5 && identQuote == 0 && p.dialectTyped == dialect.SQLServer && equalsUpper(identName, "MATCH") && p.sqlServerGraphPathAhead() {
			return p.parseSQLServerGraphMatch(identPos)
		}
		// This is a function call
		funcCall, err := p.parseFunctionCall(identName)
		if err != nil {
			return nil, err
		}
		quotes, dots := p.wholeFunctionNameQuote(p.calledNameQuote(identQuotes, identName), identName, identPos)
		funcCall.NameQuote = quotes
		funcCall.SetNameDots(dots)
		if link != "" {
			funcCall.EnsureExtras().DBLink = link
		}
		// Assign position of function name
		if funcCall.Pos.IsZero() {
			funcCall.Pos = identPos
		}

		if p.isType(models.TokenTypeLParen) && p.IsSnowflake() && len(identName) == len("IDENTIFIER") {
			return p.parseCoverageIdentifierInvocation(funcCall)
		}

		// MySQL MATCH(...) AGAINST(...) full-text search
		if len(identName) == len("MATCH") && strings.EqualFold(identName, "MATCH") && strings.EqualFold(p.currentToken.Token.Value, "AGAINST") {
			return p.parseMatchAgainst(funcCall)
		}

		// Subscript or slice on the call result: groupArray(x)[1],
		// quantiles(0.5, 0.9)(x)[1] (#605). Mirrors identifier[...] below.
		// SQLite tokenizes [name] as LBRACKET, where it is a bracket-quoted
		// alias (count(*) [cnt]), so it is not treated as a subscript there.
		if p.isType(models.TokenTypeLBracket) && p.dialect != string(keywords.DialectSQLite) {
			return p.parseArrayAccessExpression(funcCall)
		}

		return funcCall, nil
	}

	// Handle regular identifier or qualified identifier (table.column or table.*)
	ident := &ast.Identifier{Name: identName, Pos: identPos, Quoted: identQuote == '"', QuoteStyle: identQuote, Quotes: identQuotes}

	// Check for qualified identifier (table.column) or qualified asterisk (table.*)
	if p.isType(models.TokenTypePeriod) {
		if p.duckDB() && p.duckDBLambdaMethod() {
			// l.list_transform(x -> ...) has a receiver, unlike a
			// schema-qualified function such as main.list_transform(l, ...).
			return p.parseDuckDBField(ident)
		}
		if p.clickHouseValueAccess() {
			return p.parseClickHouseValueAccess(ident)
		}
		if identQuote == 0 && p.tokens[identStart].Token.Type >= models.TokenRangeKeywordStart && p.names != namesStable && ast.IsReservedNameWord(identName) {
			ident.Quotes = ident.Quotes.WithBareHash(true) // first.a: "first" is another name in Oracle
		}
		p.advance() // Consume .
		if p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul) {
			// Handle table.* (qualified asterisk).
			// Both TokenTypeAsterisk and TokenTypeMul represent '*'.
			// ident has not escaped yet, so promote it in place
			// (one allocation per qualified reference). Pos is already identPos.
			ident.Table = ident.Name
			ident.Name = "*"
			ident.Quoted = false
			ident.Quotes = p.appendBarePart(ident.Quotes)
			p.advance()
			if ident.Quotes != 0 && strings.IndexByte(ident.Table, '.') >= 0 {
				p.identifierNameDots(ident, identStart) // "a.b".*
			}
		} else if p.isQualifiedNamePart() {
			// Handle table.column (qualified identifier).
			// isNonReservedKeyword covers reserved words valid as column
			// names after a dot, e.g. table.KEY, schema.INDEX, alias.VIEW.
			// ClickHouse also allows numeric element access: d.1, tuple.2.
			// ident has not escaped yet, so promote it in place; Table must
			// be copied from Name before Name is overwritten.
			ident.Table = ident.Name
			ident.Name = p.currentToken.Token.Value
			q := p.digitLeadingQuote(ident.Name, p.currentIdentQuote())
			ident.Quoted = q == '"'
			if q != 0 {
				ident.QuoteStyle = q
			}
			if ident.Quotes != 0 || p.nameQuoteRelevant(q) {
				ident.Quotes = p.appendNamePartQuoted(ident.Quotes, q)
			}
			if p.peekTypeAt(1) == models.TokenTypePeriod && p.isBareKeywordName() {
				ident.Quotes = ident.Quotes.WithBareHash(true) // db.share.x
			}
			p.advance()

			// Multi-part reference: db.table.column (MySQL/MariaDB),
			// catalog.schema.table.column (PostgreSQL, SQL Server, Snowflake).
			// Every qualifier is folded into Table as a dotted string, mirroring
			// TableReference.Name ("db.table"), so Table + "." + Name always
			// reproduces the source reference. Only reached with 3+ parts, so the
			// two-part path stays single-allocation.
			if p.isType(models.TokenTypePeriod) {
				if err := p.parseMultiPartColumnRef(ident); err != nil {
					return nil, err
				}
			}
			if ident.Quotes != 0 && (strings.IndexByte(ident.Table, '.') >= 0 || strings.IndexByte(ident.Name, '.') >= 0) {
				p.identifierNameDots(ident, identStart) // "a.b".c
			}
			if p.isType(models.TokenTypePeriod) && !p.duckDB() { // ClickHouse t.json.^a
				return p.parseClickHouseValueAccess(ident)
			}
			if p.isType(models.TokenTypePlaceholder) {
				link = p.parseOracleCallLink() // pkg.f@remote_db(1)
			}
		} else {
			if p.isType(models.TokenTypeExists) && p.scope == scopePLSQL {
				return p.plsqlCollectionExists(ident, p.tokens[p.currentPos-1].Start)
			}
			return nil, goerrors.InvalidSyntaxError(
				"expected column name or * after table qualifier (use table.column or table.*)",
				p.currentLocation(),
				"",
			)
		}
	}

	if p.isType(models.TokenTypeLParen) {
		// Oracle outer-join marker: t.col(+)
		if p.isOuterJoinMarker() {
			return p.parseOuterJoinMarker(ident), nil
		}
		// Qualified function call: pg_catalog.now(), pkg.fn(1)
		if ident.Table != "" && ident.Name != "*" {
			return p.parseQualifiedFunctionCall(ident, link)
		}
	}

	if p.isType(models.TokenTypeExclamationMark) && p.IsSnowflake() {
		return p.parseCoverageModelReceiver(ident)
	}

	// Check for array subscript or slice syntax: identifier[...]
	// This handles: arr[1], arr[1][2], arr[1:3], arr[2:], arr[:5]
	if p.isType(models.TokenTypeLBracket) {
		return p.parseArrayAccessExpression(ident)
	}

	// Oracle ROWNUM numbers the result rows; mark it so analysis and the
	// transpiler can tell it from a column named rownum.
	if len(ident.Name) == len("ROWNUM") && identQuote == 0 && ident.Table == "" &&
		strings.EqualFold(ident.Name, "ROWNUM") && p.IsOracle() {
		ident.Pseudo = ast.PseudoColumnRownum
	}

	return ident, nil
}

// parseIdentifierLedForm parses the operands of parsePrimaryExpression that
// are introduced by an identifier token and are not names: MySQL BINARY x,
// PRIOR x in CONNECT BY, _charset'..' strings, TRY_CAST, SAFE_CAST and
// EXTRACT. ok is false, with nothing consumed, when none applies.
func (p *Parser) parseIdentifierLedForm() (expr ast.Expression, ok bool, err error) {
	if p.isMySQLBinaryOperator() {
		expr, err = p.parseMySQLBinaryOperator()
		return expr, true, err
	}
	if p.inConnectBy && p.isConnectByPrior() {
		expr, err = p.parseConnectByPrior()
		return expr, true, err
	}
	if p.mayStartPrefixedString() {
		if lit, ok := p.parsePrefixedStringLiteral(); ok {
			return lit, true, nil
		}
	}
	v := p.currentToken.Token.Value
	switch len(v) {
	case len("COLLATION"):
		if p.peekTypeAt(1) == models.TokenTypeFor && p.IsPostgreSQL() && p.isWord("COLLATION") {
			expr, err = p.parsePostgresCollationFor()
			return expr, true, err
		}
		if p.peekTypeAt(1) == models.TokenTypeLParen && p.isBigQuerySafeCast() {
			expr, err = p.parseSafeCastExpression()
			return expr, true, err
		}
	case len("OPERATOR"):
		if p.peekTypeAt(1) == models.TokenTypeLParen && p.IsPostgreSQL() {
			if expr, ok, err = p.postgresQualifiedPrefix(); ok {
				return expr, true, err
			}
		}
		if p.peekTypeAt(1) == models.TokenTypeLParen && strings.EqualFold(v, "TRY_CAST") {
			expr, err = p.parseTryCastExpression()
			return expr, true, err
		}
	case len("EXTRACT"):
		if p.peekTypeAt(1) == models.TokenTypeLParen && strings.EqualFold(v, "EXTRACT") {
			expr, err = p.parseExtractExpression()
			return expr, true, err
		}
	case len("NAN"):
		if p.IsClickHouse() && p.isClickHouseFloatWord() {
			p.advance()
			return &ast.LiteralValue{Type: "float", Value: v}, true, nil
		}
	case len("JSON"):
		if p.IsOracle() && p.isOracleJSONObject() {
			p.advance()
			expr, err = p.parseObjectLiteral()
			return expr, true, err
		}
	}
	return nil, false, nil
}
