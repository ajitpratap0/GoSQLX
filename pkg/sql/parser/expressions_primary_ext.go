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

// Package parser - expressions_primary_ext.go
// Primary expressions beyond identifiers, literals and plain function calls:
// keyword-named functions (LEFT(s, 2), GROUPING(a), ROW(1, 2)), qualified
// function calls (pg_catalog.now()), typed literals (DATE '2024-01-01'),
// national strings (N'abc'), the Oracle (+) marker, CONNECT_BY_ROOT, PRIOR in
// the select list, NEXT VALUE FOR, and MySQL @@system variables and
// := assignment.

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// isKeywordFunctionName reports whether the current token is a keyword that
// names an ordinary function when it is directly followed by '(':
// LEFT(s, 2), RIGHT(s, 2), GROUPING(a), TRUNCATE(x, 1), DEFAULT(col),
// ROW(1, 2), INSERT(s, 1, 2, 'x'), ClickHouse any(x), range(n), like(s, p) and ilike(s, p), and
// Snowflake HASH(a) and FILTER(a, f). It is consulted only when no other primary expression
// matched, so it never changes how a valid expression parses.
func (p *Parser) isKeywordFunctionName() bool {
	if p.peekToken().Token.Type != models.TokenTypeLParen || p.currentToken.Token.Quote != 0 {
		return false
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypeLeft, models.TokenTypeRight, models.TokenTypeGrouping,
		models.TokenTypeTruncate, models.TokenTypeDefault, models.TokenTypeRange,
		models.TokenTypeRow, models.TokenTypeInsert, models.TokenTypeAny:
		return true
	case models.TokenTypeLike, models.TokenTypeILike:
		// ClickHouse has like(s, pattern) and ilike(s, pattern) functions.
		return p.IsClickHouse()
	case models.TokenTypeFilter:
		// Snowflake has a FILTER(array, lambda) function.
		return p.dialect == string(keywords.DialectSnowflake)
	case models.TokenTypeKeyword:
		// Keywords without a dedicated token type (HASH, ...). Words that
		// introduce a clause are never function names.
		return isFunctionKeywordWord(p.currentToken.Token.Value)
	}
	return false
}

// isFunctionKeywordWord reports whether a generic keyword may be written as
// a function name.
func isFunctionKeywordWord(w string) bool {
	return len(w) == 4 && strings.EqualFold(w, "HASH")
}

// parseKeywordFunctionCall parses a keyword-named function call; the current
// token is the keyword and the next one is '('.
func (p *Parser) parseKeywordFunctionCall() (ast.Expression, error) {
	pos := p.currentLocation()
	name := p.currentToken.Token.Value
	p.advance() // Consume the keyword
	fc, err := p.parseFunctionCall(name)
	if err != nil {
		return nil, err
	}
	if fc.Pos.IsZero() {
		fc.Pos = pos
	}
	if p.isType(models.TokenTypeLBracket) && p.dialect != string(keywords.DialectSQLite) {
		return p.parseArrayAccessExpression(fc)
	}
	return fc, nil
}

// parseQualifiedFunctionCall parses a schema- or package-qualified function
// call such as pg_catalog.now(), auth.uid() or DBMS_RANDOM.VALUE(1, 100).
// ident holds the qualified name (Table + "." + Name) and the current token
// is '('. link is the Oracle database link written before it, or "".
func (p *Parser) parseQualifiedFunctionCall(ident *ast.Identifier, link string) (ast.Expression, error) {
	fc, err := p.parseFunctionCall(ident.Table + "." + ident.Name)
	if err != nil {
		return nil, err
	}
	fc.NameQuote = ident.Quotes
	fc.SetNameDots(ident.NameDots())
	if link != "" {
		fc.EnsureExtras().DBLink = link
	}
	if fc.Pos.IsZero() {
		fc.Pos = ident.Pos
	}
	if p.isType(models.TokenTypeLBracket) && p.dialect != string(keywords.DialectSQLite) {
		return p.parseArrayAccessExpression(fc)
	}
	return fc, nil
}

// isOuterJoinMarker reports whether the current tokens are the Oracle
// outer-join marker "(+)".
func (p *Parser) isOuterJoinMarker() bool {
	return p.isType(models.TokenTypeLParen) &&
		p.peekToken().Token.Type == models.TokenTypePlus &&
		p.tokenAt(2).Token.Type == models.TokenTypeRParen
}

// parseOuterJoinMarker consumes "(+)" and wraps expr.
func (p *Parser) parseOuterJoinMarker(expr ast.Expression) ast.Expression {
	p.advance() // Consume (
	p.advance() // Consume +
	p.advance() // Consume )
	return &ast.OuterJoinMarker{Expr: expr}
}

// typedLiteralTypes are the type names that form a typed literal with a
// following string (DATE '2024-01-01') in every dialect that supports the
// syntax. PostgreSQL accepts any type name (see isTypedLiteralStart).
func isTypedLiteralType(name string) bool {
	switch len(name) {
	case 4:
		return strings.EqualFold(name, "DATE") || strings.EqualFold(name, "TIME")
	case 9:
		return strings.EqualFold(name, "TIMESTAMP")
	}
	return false
}

// nextMayEndTypedLiteral reports whether the token after the current one is a
// string literal or a parameter; it is an inlinable screen for
// isTypedLiteralStart.
func (p *Parser) nextMayEndTypedLiteral() bool {
	if i := p.currentPos + 1; i < len(p.tokens) {
		t := p.tokens[i].Token.Type
		return t == models.TokenTypeString || t == models.TokenTypeSingleQuotedString || t == models.TokenTypePlaceholder
	}
	return false
}

// isTypedLiteralStart reports whether the current identifier and the string
// literal after it form a typed literal: DATE '2024-01-01', TIMESTAMP '...',
// or in PostgreSQL any type name, as in inet '10.0.0.1'. SQL Server and
// SQLite read a string after an expression as its alias, so they have no
// typed literals. A word glued to the quote (E'..', X'..', _utf8mb4'..') is a
// string prefix, not a type.
//
// An application parameter whose driver writes the string into the text can
// stand for it (DATE %s), but only after the type names of every dialect: in
// PostgreSQL any word before %s would read as a type otherwise.
func (p *Parser) isTypedLiteralStart() bool {
	nextType := p.peekTypeAt(1)
	param := nextType == models.TokenTypePlaceholder && isHostTextParam(p.peekToken().Token)
	if !param && nextType != models.TokenTypeString && nextType != models.TokenTypeSingleQuotedString {
		return false
	}
	if !p.isType(models.TokenTypeIdentifier) || p.currentToken.Token.Quote != 0 {
		return false
	}
	if p.currentToken.End == p.peekToken().Start && !p.currentToken.End.IsZero() {
		return false
	}
	switch p.dialect {
	case string(keywords.DialectSQLServer), string(keywords.DialectSQLite):
		return false
	case string(keywords.DialectPostgreSQL), string(keywords.DialectDuckDB):
		return !param || isTypedLiteralType(p.currentToken.Token.Value)
	case string(keywords.DialectBigQuery):
		return isTypedLiteralType(p.currentToken.Token.Value) || isBigQueryTypedLiteralType(p.currentToken.Token.Value)
	}
	return isTypedLiteralType(p.currentToken.Token.Value)
}

// zoneLiteralHead reports whether the current identifier may begin
// TIME/TIMESTAMP [(n)] WITH|WITHOUT TIME ZONE 'value'. It is the cheap screen
// for timeZoneLiteralLen: a TIME or TIMESTAMP word followed by WITH, WITHOUT
// or a parenthesis, in a dialect that has the syntax (PostgreSQL and the
// generic dialect).
func (p *Parser) zoneLiteralHead() bool {
	n := len(p.currentToken.Token.Value)
	if n != 4 && n != 9 || p.currentToken.Token.Type != models.TokenTypeIdentifier {
		return false
	}
	switch p.peekToken().Token.Type {
	case models.TokenTypeWith, models.TokenTypeIdentifier, models.TokenTypeLParen:
	default:
		return false
	}
	// TIME and TIMESTAMP start with T, whose only case-fold partner is t:
	// a byte test turns other words away before the EqualFold calls.
	if p.currentToken.Token.Value[0]|0x20 != 't' ||
		p.currentToken.Token.Quote != 0 || !isTypedLiteralType(p.currentToken.Token.Value) ||
		strings.EqualFold(p.currentToken.Token.Value, "DATE") {
		return false
	}
	// Only PostgreSQL has the typed literal (checked against the engines:
	// Oracle rejects it, and MySQL, MariaDB, ClickHouse, SQL Server and
	// SQLite read the words as a column and an alias).
	return p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.DuckDB)
}

// timeZoneLiteralLen returns the number of tokens before the string literal
// of TIME|TIMESTAMP [(n)] WITH|WITHOUT TIME ZONE 'value' when the current
// tokens spell that literal, and 0 otherwise.
func (p *Parser) timeZoneLiteralLen() int {
	i := 1
	if p.tokenAt(i).Token.Type == models.TokenTypeLParen {
		if p.tokenAt(i+1).Token.Type != models.TokenTypeNumber || p.tokenAt(i+2).Token.Type != models.TokenTypeRParen {
			return 0
		}
		i += 3
	}
	w := p.tokenAt(i).Token
	if w.Quote != 0 || !strings.EqualFold(w.Value, "WITH") && !strings.EqualFold(w.Value, "WITHOUT") {
		return 0
	}
	if w.Type != models.TokenTypeWith && w.Type != models.TokenTypeIdentifier {
		return 0
	}
	for j, word := range [...]string{"TIME", "ZONE"} {
		t := p.tokenAt(i + 1 + j).Token
		if t.Quote != 0 || !strings.EqualFold(t.Value, word) {
			return 0
		}
	}
	if t := p.tokenAt(i + 3).Token.Type; t != models.TokenTypeString && t != models.TokenTypeSingleQuotedString {
		return 0
	}
	return i + 3
}

// parseZoneTypedLiteral parses TIME|TIMESTAMP [(n)] WITH|WITHOUT TIME ZONE
// 'value'; n is the token count timeZoneLiteralLen returned. The type name
// keeps the words as written, joined by single spaces.
func (p *Parser) parseZoneTypedLiteral(n int) ast.Expression {
	lit := &ast.TypedLiteral{Pos: p.currentLocation()}
	var sb strings.Builder
	prev := ""
	for i := 0; i < n; i++ {
		v := p.currentToken.Token.Value
		if i > 0 && v != "(" && v != ")" && prev != "(" {
			sb.WriteByte(' ')
		}
		sb.WriteString(v)
		prev = v
		p.advance()
	}
	lit.TypeName = sb.String()
	lit.Value = p.currentToken.Token.Value
	lit.RawBackslash = p.rawStringLiterals
	p.advance() // Consume the string
	return lit
}

// parseTypedLiteral parses TYPE 'value' or TYPE %s; the current token is the type name.
func (p *Parser) parseTypedLiteral() ast.Expression {
	lit := &ast.TypedLiteral{TypeName: p.currentToken.Token.Value, Pos: p.currentLocation()}
	p.advance() // Consume the type name
	lit.Value = p.currentToken.Token.Value
	lit.Parameter = p.isType(models.TokenTypePlaceholder)
	lit.RawBackslash = p.rawStringLiterals && !lit.Parameter
	p.advance() // Consume the string or the parameter
	return lit
}

// parseStringLiteralExpr parses a string literal. In MySQL, MariaDB and
// PostgreSQL adjacent string literals are one literal ('a' 'b' is 'ab'), so
// they are merged.
func (p *Parser) parseStringLiteralExpr() ast.Expression {
	value := p.currentToken.Token.Value
	first := p.currentPos
	p.advance()
	switch p.currentToken.Token.Type {
	case models.TokenTypeDoubleQuotedString:
		if p.dialectTyped.IsMySQLFamily() {
			return p.mysqlMariaDBStringPieces(value, first, "")
		}
	case models.TokenTypeString, models.TokenTypeSingleQuotedString:
		if p.dialectTyped.IsMySQLFamily() && p.mysqlMariaDBStringPieceAt(0) {
			return p.mysqlMariaDBStringPieces(value, first, "")
		}
		if !p.concatsAdjacentStrings() {
			break
		}
		return p.stringPieces(value, first)
	}
	return p.newStringLiteralFrom(value, first)
}

// stringPieces reads the literals that continue the one just read.
func (p *Parser) stringPieces(value string, first int) *ast.LiteralValue {
	onLines := false
	var sb strings.Builder
	sb.WriteString(value)
	pieces := []string{value}
	for p.isType(models.TokenTypeString) || p.isType(models.TokenTypeSingleQuotedString) {
		onLines = onLines || p.currentToken.Start.Line > p.tokens[p.currentPos-1].End.Line
		sb.WriteString(p.currentToken.Token.Value)
		pieces = append(pieces, p.currentToken.Token.Value)
		p.advance()
	}
	lit := p.newStringLiteralFrom(sb.String(), first)
	if len(pieces) > 1 {
		// Formatting writes the literals back as written.
		lit.EnsureExtras().Pieces = &ast.StringPieces{Texts: pieces, OnLines: onLines}
	}
	return lit
}

// concatsAdjacentStrings reports whether the dialect reads adjacent string
// literals as one literal.
func (p *Parser) concatsAdjacentStrings() bool {
	switch p.dialect {
	case string(keywords.DialectMySQL), string(keywords.DialectMariaDB), string(keywords.DialectPostgreSQL):
		return true
	}
	return false
}

// isNextValueFor reports whether the current tokens start NEXT VALUE FOR.
func (p *Parser) isNextValueFor() bool {
	return p.isType(models.TokenTypeNext) &&
		strings.EqualFold(p.peekToken().Token.Value, "VALUE") &&
		p.tokenAt(2).Token.Type == models.TokenTypeFor
}

// isPreviousValueFor reports whether the current tokens start MariaDB's
// PREVIOUS VALUE FOR. PREVIOUS is an ordinary word, so it must be followed
// by VALUE FOR to count.
func (p *Parser) isPreviousValueFor() bool {
	return len(p.currentToken.Token.Value) == len("PREVIOUS") && p.currentToken.Token.Quote == 0 &&
		strings.EqualFold(p.currentToken.Token.Value, "PREVIOUS") &&
		p.peekValueIs(1, "VALUE") && p.tokenAt(2).Token.Type == models.TokenTypeFor &&
		(p.dialect == string(keywords.DialectMariaDB) || p.dialect == "" || p.dialect == string(keywords.DialectGeneric))
}

// parseNextValueFor parses NEXT VALUE FOR [schema.]sequence, or MariaDB's
// PREVIOUS VALUE FOR [schema.]sequence.
func (p *Parser) parseNextValueFor() (ast.Expression, error) {
	pos := p.currentLocation()
	previous := !p.isType(models.TokenTypeNext)
	p.advance() // Consume NEXT / PREVIOUS
	p.advance() // Consume VALUE
	p.advance() // Consume FOR
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("sequence name after NEXT VALUE FOR")
	}
	from := p.currentPos
	quotes := p.appendNamePart(0)
	var sb strings.Builder
	sb.WriteString(p.currentToken.Token.Value)
	p.advance()
	for p.isType(models.TokenTypePeriod) {
		p.advance() // Consume .
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("sequence name after .")
		}
		sb.WriteByte('.')
		sb.WriteString(p.currentToken.Token.Value)
		quotes = p.appendNamePart(quotes)
		p.advance()
	}
	seq := &ast.NextValueForExpression{Sequence: sb.String(), Previous: previous, Pos: pos}
	if dots := p.joinedNameDots(quotes, from); dots != 0 {
		// Other names need no marks: SQL() delimits a part by its content.
		seq.SequenceQuote = quotes
		seq.SetSequenceDots(dots)
	}
	if p.IsSQLServer() && p.matchType(models.TokenTypeOver) {
		w, err := p.parseWindowSpec()
		if err != nil {
			return nil, err
		}
		if len(w.OrderBy) == 0 || len(w.PartitionBy) > 0 || w.BaseWindow != "" || w.FrameClause != nil {
			return nil, p.expectedError("OVER (ORDER BY ...) after NEXT VALUE FOR")
		}
		seq.Over = w
	}
	return seq, nil
}

// isSystemVariable reports whether the current token starts a MySQL/MariaDB
// system variable reference (@@name). PostgreSQL uses @@ only as an operator.
func (p *Parser) isSystemVariable() bool {
	if !p.isType(models.TokenTypeAtAt) || p.dialect == string(keywords.DialectPostgreSQL) {
		return false
	}
	next := p.peekToken().Token
	return next.Quote == 0 && next.Value != "" && isBareWord(next.Value)
}

// parseSystemVariable parses @@name or @@scope.name.
func (p *Parser) parseSystemVariable() ast.Expression {
	sv := &ast.SystemVariable{Pos: p.currentLocation()}
	p.advance() // Consume @@
	name := p.currentToken.Token.Value
	p.advance()
	if p.isType(models.TokenTypePeriod) && (ast.SystemVariableScopeText(name) != "" || p.bigQueryErrorScope(name)) {
		next := p.peekToken().Token
		if next.Quote == 0 && isBareWord(next.Value) {
			p.advance() // Consume .
			sv.Scope = name
			name = p.currentToken.Token.Value
			p.advance()
		}
	}
	sv.Name = name
	return sv
}

// isVariableAssignment reports whether the current tokens are the MySQL
// assignment operator ":=" after a user variable.
func (p *Parser) isVariableAssignment() bool {
	if !p.isType(models.TokenTypeAssignment) &&
		(!p.isType(models.TokenTypeColon) || p.peekToken().Token.Type != models.TokenTypeEq) {
		return false
	}
	switch p.dialect {
	case string(keywords.DialectMySQL), string(keywords.DialectMariaDB):
		return true
	}
	return false
}

// isUserVariable reports whether e is a MySQL user variable (@name, not a
// @@system variable or a ? placeholder): the only target MySQL's :=
// assigns to inside an expression.
func isUserVariable(e ast.Expression) bool {
	lit, ok := e.(*ast.LiteralValue)
	if !ok || lit.Type != "placeholder" {
		return false
	}
	v, ok := lit.Value.(string)
	return ok && len(v) > 1 && v[0] == '@' && v[1] != '@'
}

// parseVariableAssignment parses ":= expr" after target.
func (p *Parser) parseVariableAssignment(target ast.Expression) (ast.Expression, error) {
	pos := p.currentLocation()
	if !p.isType(models.TokenTypeAssignment) {
		p.advance() // Consume : of a split ":="
	}
	p.advance() // Consume := or =
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	return &ast.AssignmentExpression{Target: target, Value: value, Pos: pos}, nil
}

// isHierarchicalOperator reports whether the current identifier is the
// Oracle CONNECT_BY_ROOT operator, or PRIOR used in the select list, applied
// to the operand that follows. The length screen inlines into
// parsePrimaryExpression.
func (p *Parser) isHierarchicalOperator() bool {
	n := len(p.currentToken.Token.Value)
	return (n == len("CONNECT_BY_ROOT") || n == len("PRIOR")) && p.isHierarchicalOperatorAt()
}

// isHierarchicalOperatorAt is isHierarchicalOperator past the length screen.
func (p *Parser) isHierarchicalOperatorAt() bool {
	v := p.currentToken.Token.Value
	if len(v) != len("CONNECT_BY_ROOT") && len(v) != len("PRIOR") {
		return false
	}
	if p.currentToken.Token.Quote != 0 {
		return false
	}
	oracle := p.dialect == string(keywords.DialectOracle)
	if !oracle && p.dialect != string(keywords.DialectSnowflake) {
		return false
	}
	next := p.peekToken().Token
	if next.Type != models.TokenTypeIdentifier && next.Type != models.TokenTypeDoubleQuotedString &&
		next.Type != models.TokenTypeLParen {
		return false
	}
	// PRIOR outside CONNECT BY is Oracle-only; elsewhere "prior x" is a
	// column named prior with the alias x.
	return strings.EqualFold(v, "CONNECT_BY_ROOT") || (oracle && strings.EqualFold(v, "PRIOR"))
}

// parseHierarchicalOperator parses CONNECT_BY_ROOT expr or PRIOR expr.
func (p *Parser) parseHierarchicalOperator() (ast.Expression, error) {
	pos := p.currentLocation()
	root := len(p.currentToken.Token.Value) == len("CONNECT_BY_ROOT")
	p.advance() // Consume the operator
	operand, err := p.parseUnaryOperand()
	if err != nil {
		return nil, err
	}
	if root {
		return &ast.ConnectByRootExpression{Expr: operand, Pos: pos}, nil
	}
	return &ast.UnaryExpression{Operator: ast.Prior, Expr: operand, Pos: pos}, nil
}

// parsePrimaryFallback parses the primary expressions tried only after every
// common form failed to match. It returns a nil expression when none applies.
func (p *Parser) parsePrimaryFallback() (ast.Expression, error) {
	switch {
	case p.isKeywordFunctionName():
		return p.parseKeywordFunctionCall()
	case p.isNextValueFor():
		return p.parseNextValueFor()
	case p.isSystemVariable():
		v := p.parseSystemVariable()
		if p.isType(models.TokenTypeLBracket) && p.dialectTyped == dialect.BigQuery {
			return p.parseArrayAccessExpression(v) // @@error.stack_trace[OFFSET(0)]
		}
		return v, nil
	case p.isUnreservedWord():
		return p.parseSharedName()
	}
	return nil, nil
}

// errUnexpectedPrimary is the error for a token that cannot start a primary
// expression.
func (p *Parser) errUnexpectedPrimary() error {
	return goerrors.UnexpectedTokenError(
		p.currentToken.Token.Type.String(),
		p.currentToken.Token.Value,
		p.currentLocation(),
		"",
	)
}

// hasBracketArrayLiterals reports whether the dialect writes array literals
// as bare brackets: [1, 2, 3].
func (p *Parser) hasBracketArrayLiterals() bool {
	return p.dialect == string(keywords.DialectClickHouse) || p.dialect == string(keywords.DialectSnowflake) ||
		p.dialect == string(keywords.DialectBigQuery)
}

// parseBracketArrayPrimary parses a bare bracket array literal and any
// subscripts that follow it: [1, 2, 3][2].
func (p *Parser) parseBracketArrayPrimary() (ast.Expression, error) {
	arr, err := p.parseBracketArrayLiteral()
	if err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeLBracket) {
		return p.parseArrayAccessExpression(arr)
	}
	return arr, nil
}

// parseODBCEscape parses an ODBC escape sequence, which MySQL and MariaDB
// accept: {d 'date'}, {t 'time'}, {ts 'timestamp'} and {fn function(...)}.
// The current token is the opening brace.
func (p *Parser) parseODBCEscape() (ast.Expression, error) {
	esc := &ast.ODBCEscape{Pos: p.currentLocation()}
	p.advance() // Consume {
	kind := ""
	if t := p.currentToken.Token; t.Quote == 0 && t.Type != models.TokenTypeString &&
		t.Type != models.TokenTypeSingleQuotedString {
		kind = strings.ToLower(ast.ODBCEscapeKindText(t.Value))
	}
	if kind == "" {
		return nil, p.expectedError("d, t, ts or fn after { (ODBC escape)")
	}
	esc.Kind = kind
	p.advance() // Consume the kind
	if kind == "fn" {
		fn, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if _, ok := fn.(*ast.FunctionCall); !ok {
			return nil, p.expectedError("function call after {fn")
		}
		esc.Expr = fn
	} else {
		if !p.isStringLiteral() {
			return nil, p.expectedError("string literal after {" + kind)
		}
		esc.Expr = p.newStringLiteral(p.currentToken.Token.Value)
		p.advance()
	}
	if !p.isType(models.TokenTypeRBrace) {
		return nil, p.expectedError("} to close the ODBC escape")
	}
	p.advance() // Consume }
	return esc, nil
}

// parsePartitionFunction parses the SQL Server $PARTITION.[db.]function(expr)
// call after the $PARTITION word; the current token is the '.'. It is a call
// whose name is the dotted text.
func (p *Parser) parsePartitionFunction(word string, pos models.Location) (ast.Expression, error) {
	var sb strings.Builder
	sb.WriteString(word)
	for p.isType(models.TokenTypePeriod) {
		p.advance() // Consume .
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("partition function name after $PARTITION.")
		}
		sb.WriteByte('.')
		sb.WriteString(p.currentToken.Token.Value)
		p.advance()
	}
	fc, err := p.parseFunctionCall(sb.String())
	if err != nil {
		return nil, err
	}
	if fc.Pos.IsZero() {
		fc.Pos = pos
	}
	return fc, nil
}
