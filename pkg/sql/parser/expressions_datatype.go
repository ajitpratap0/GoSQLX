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

// Package parser - expressions_datatype.go
// Data type names for CAST(expr AS type) and expr::type.

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// colonCast builds the node for expr::type. In SQL Server "::" is never a cast:
// expr::Name(args) is a static member access (geography::Point(47.6, -122.3,
// 4326)), kept as such so it renders back unchanged. The left side must be a bare type name (a literal is never one), and a
// built-in type keyword before the parentheses (x::varchar(2)) keeps its cast
// meaning.
func (p *Parser) colonCast(expr ast.Expression, dataType string) *ast.CastExpression {
	_, typeName := expr.(*ast.Identifier)
	return &ast.CastExpression{
		Expr:         expr,
		Type:         dataType,
		StaticMember: typeName && p.IsSQLServer() && !p.typeNameKeyword && strings.IndexByte(dataType, '(') > 0,
	}
}

// parseDataType parses a SQL data type for CAST or :: expressions.
//
// It handles simple types (INTEGER, TEXT), schema-qualified types
// (public.mood), parameterized types (VARCHAR(100), NUMERIC(10,2)),
// multi-word types (DOUBLE PRECISION, CHARACTER VARYING, TIMESTAMP WITH TIME
// ZONE, MySQL SIGNED INTEGER and UNSIGNED), a MySQL CHARACTER SET suffix
// (CHAR(10) CHARACTER SET utf8mb4) and array dimensions (int[], text[][3]).
// The result is the type text with single spaces between words.
func (p *Parser) parseDataType() (string, error) {
	return p.parseDataTypeHint("Use TYPE(precision[, scale]) syntax")
}

// parseDataTypeHint is parseDataType with the hint attached to a malformed
// type parameter error.
func (p *Parser) parseDataTypeHint(paramHint string) (string, error) {
	// Data type can be an identifier or a keyword like INT, VARCHAR, etc.
	if !p.isIdentifier() && !p.isDataTypeKeyword() && !p.isArrayTypeName() && !(p.isType(models.TokenTypeArray) && p.IsBigQuery()) {
		return "", p.expectedError("data type")
	}

	first := typeNameTokenSQL(p.currentToken.Token)
	p.typeNameKeyword = p.isDataTypeKeyword()
	isArrayName := p.isArrayTypeName()
	// In SQL Server "::" introduces a static member call (geography::Point(
	// -122.3, @lat)), whose arguments are expressions, not type parameters.
	staticMember := p.IsSQLServer() && p.staticMemberReceiver(p.currentPos-1)
	bigQueryArray := p.isType(models.TokenTypeArray) && p.IsBigQuery()
	p.advance() // Consume type name
	if bigQueryArray && !p.isType(models.TokenTypeLt) {
		// BigQuery has no bare ARRAY or ARRAY(T) type: it is ARRAY<T>.
		return "", p.expectedError("< after ARRAY")
	}
	if isArrayName && p.dialectTyped == dialect.ClickHouse && !p.isType(models.TokenTypeLParen) {
		// ClickHouse has no bare ARRAY type: it is Array(T).
		return "", p.expectedError("( after Array")
	}

	// BigQuery ARRAY<T> and STRUCT<name T, ...>.
	if p.isType(models.TokenTypeLt) && p.IsBigQuery() && (equalsUpper(first, "ARRAY") || equalsUpper(first, "STRUCT")) {
		typeArgs, err := p.parseBigQueryTypeArgs(equalsUpper(first, "ARRAY"))
		if err != nil {
			return "", err
		}
		return first + typeArgs, nil
	}

	// Fast path: a single plain word, as in x::int or CAST(x AS text).
	switch p.currentToken.Token.Type {
	case models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypePeriod:
	default:
		if p.dataTypeWordClass(first) == typeWordNone && (isArrayName || !p.atPostfixArray()) {
			return first, nil
		}
	}

	// Use strings.Builder for efficient string concatenation
	var sb strings.Builder
	sb.WriteString(first)

	// Schema-qualified type: public.my_enum, pg_catalog.int4.
	for p.isType(models.TokenTypePeriod) && (p.peekTypeAt(1) == models.TokenTypeIdentifier || p.peekTypeAt(1) == models.TokenTypeDoubleQuotedString) {
		p.advance() // Consume .
		sb.WriteByte('.')
		sb.WriteString(typeNameTokenSQL(p.currentToken.Token))
		p.advance()
	}

	class := p.dataTypeWordClass(first)
	national := equalsUpper(first, "NATIONAL")

	// Words that follow the type name directly (DOUBLE PRECISION,
	// CHARACTER VARYING, SIGNED INTEGER) and, for the temporal types, come
	// after the precision (TIMESTAMP(3) WITH TIME ZONE).
	if class != typeWordTemporal {
		p.writeTypeWords(&sb, class, national)
	}

	// Check for type parameters (e.g., VARCHAR(100), DECIMAL(10,2))
	if p.isType(models.TokenTypeLParen) && p.nestedTypeArgsAllowed(first, staticMember) && !p.typeParamsSimple() {
		// Nested or non-numeric parameters: Array(Nullable(String)),
		// DateTime64(3, 'UTC'), Enum8('a' = 1), Tuple(a UInt8), ARRAY(INT),
		// and static-method arguments such as geography::Point(@lat, 1 + 2).
		if !staticMember {
			if err := p.checkTypeArgsUnsigned(paramHint); err != nil {
				return "", err
			}
		}
		args, err := p.parseTypeArgsString()
		if err != nil {
			return "", err
		}
		sb.WriteString(args)
	} else if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		sb.WriteByte('(')

		paramCount := 0
		for !p.isType(models.TokenTypeRParen) {
			if paramCount > 0 {
				if !p.isType(models.TokenTypeComma) {
					return "", p.expectedError(", or )")
				}
				sb.WriteString(p.currentToken.Token.Value)
				p.advance() // Consume comma
			}

			// Parse parameter (should be a number or identifier). Only the
			// arguments of a SQL Server static member call take a sign:
			// geography::Point(47.6, -122.3, 4326). A type parameter list
			// keeps v1.18's unsigned grammar in every dialect.
			if staticMember && (p.isType(models.TokenTypeMinus) || p.isType(models.TokenTypePlus)) && p.peekTypeAt(1) == models.TokenTypeNumber {
				sb.WriteString(p.currentToken.Token.Value)
				p.advance()
			}
			if !p.isType(models.TokenTypeNumber) && !p.isType(models.TokenTypeIdentifier) && !p.isNumericLiteral() {
				return "", goerrors.InvalidSyntaxError(
					fmt.Sprintf("expected numeric type parameter, got '%s'", p.currentToken.Token.Value),
					p.currentLocation(),
					"",
				).WithHint(paramHint)
			}

			sb.WriteString(p.currentToken.Token.Value)
			p.advance()
			paramCount++
		}

		sb.WriteByte(')')

		if !p.isType(models.TokenTypeRParen) {
			return "", p.expectedError(")")
		}
		p.advance() // Consume )
	}

	if class == typeWordTemporal || class == typeWordChar {
		p.writeTypeWords(&sb, class, false)
	}

	// SQL standard postfix array: INTEGER ARRAY, INTEGER ARRAY[3].
	if !isArrayName && p.atPostfixArray() {
		sb.WriteString(" ")
		sb.WriteString(p.currentToken.Token.Value)
		p.advance()
	}

	// Check for array type suffixes (e.g., INTEGER[], TEXT[][], INT[3])
	for p.isType(models.TokenTypeLBracket) {
		p.advance() // Consume [
		sb.WriteByte('[')
		if p.isType(models.TokenTypeNumber) {
			sb.WriteString(p.currentToken.Token.Value)
			p.advance()
		}
		if !p.isType(models.TokenTypeRBracket) {
			return "", p.expectedError("]")
		}
		p.advance() // Consume ]
		sb.WriteByte(']')
	}

	return sb.String(), nil
}

// staticMemberReceiver reports whether the "::" at token index colon follows
// a SQL Server CLR type name, so that the "::" may start a static member call
// (geography::Point(47.6, -122.3, 4326)) rather than a cast. The receiver is
// a type when it is one of the CLR system types geography, geometry and
// hierarchyid, bare or bracketed ([geography]), or a two-part name in the dbo
// or sys schema (sys.geography, [dbo].[MyType]::Parse('x')). Any other name,
// bracketed or qualified (x, [x], t.x, s.MyType), keeps v1.18's cast reading
// (#1045): t.x::Foo(1) stays a cast, as earlier releases parsed it, and
// t.x::Foo(-1) stays rejected. SQL Server itself binds any schema.name before
// "::" as a type (error 243 even for a column in scope), so widening this to
// every schema would change what earlier releases accepted. SQL Server allows
// at most one prefix on a type name (error 117), so a three-part receiver
// (db.dbo.T) is never a type.
func (p *Parser) staticMemberReceiver(colon int) bool {
	if colon < 1 || colon >= len(p.tokens) || p.tokens[colon].Token.Type != models.TokenTypeDoubleColon {
		return false
	}
	name := p.tokens[colon-1].Token
	if !isNameToken(name) {
		return false
	}
	if colon < 2 || p.tokens[colon-2].Token.Type != models.TokenTypePeriod {
		return isCLRSystemType(name.Value)
	}
	if colon < 3 || colon >= 4 && p.tokens[colon-4].Token.Type == models.TokenTypePeriod {
		return false
	}
	schema := p.tokens[colon-3].Token
	return isNameToken(schema) && (equalsUpper(schema.Value, "DBO") || equalsUpper(schema.Value, "SYS"))
}

// isNameToken reports whether tok is an identifier, bare, bracketed or
// double-quoted, rather than a literal or punctuation.
func isNameToken(tok models.Token) bool {
	return tok.Type == models.TokenTypeIdentifier || tok.Type == models.TokenTypeDoubleQuotedString
}

// isCLRSystemType reports whether name is one of SQL Server's CLR system
// types, whose static members are called as geography::Point(...).
func isCLRSystemType(name string) bool {
	return equalsUpper(name, "GEOGRAPHY") || equalsUpper(name, "GEOMETRY") || equalsUpper(name, "HIERARCHYID")
}

// checkTypeArgsUnsigned rejects arithmetic in the nested type parameter group
// at the current token, as v1.18 did for every type parameter: a sign or an
// operator in Nullable(Decimal(10, -2)), Decimal(10, -(2)) or Decimal(10, 1+1).
// The only sign kept is an Enum value's (Enum8('a' = -1)). It consumes nothing.
func (p *Parser) checkTypeArgsUnsigned(paramHint string) error {
	depth := 0
	for i := 0; ; i++ {
		tok := p.tokenAt(i)
		switch tok.Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			if depth--; depth == 0 {
				return nil
			}
		case models.TokenTypeEOF:
			return nil // parseTypeArgsString reports the missing ")"
		case models.TokenTypeMinus, models.TokenTypePlus:
			if p.tokenAt(i-1).Token.Type == models.TokenTypeEq && p.tokenAt(i+1).Token.Type == models.TokenTypeNumber {
				continue
			}
			fallthrough
		case models.TokenTypeMul, models.TokenTypeAsterisk, models.TokenTypeDiv, models.TokenTypeMod:
			return goerrors.InvalidSyntaxError(
				fmt.Sprintf("expected numeric type parameter, got '%s'", tok.Token.Value),
				tok.Start,
				"",
			).WithHint(paramHint)
		}
	}
}

// nestedTypeArgsAllowed reports whether the type name first may take nested or
// non-numeric parameters: ClickHouse types such as Array(Nullable(String)),
// DateTime64(3, 'UTC') and Enum8('a' = 1); Snowflake's structured ARRAY(T),
// OBJECT(...), MAP(K, V) and VECTOR(T, n); and the arguments of a SQL Server
// static member call. SQL Server rejects such parameters in CAST, and
// Snowflake rejects them on other type names.
func (p *Parser) nestedTypeArgsAllowed(first string, staticMember bool) bool {
	switch p.dialectTyped {
	case dialect.ClickHouse:
		return true
	case dialect.SQLServer:
		return staticMember
	case dialect.Snowflake:
		return equalsUpper(first, "ARRAY") || equalsUpper(first, "OBJECT") ||
			equalsUpper(first, "MAP") || equalsUpper(first, "VECTOR")
	}
	return false
}

// isArrayTypeName reports whether the current token is the unquoted word
// ARRAY used as a type name: Snowflake ARRAY / ARRAY(INT) and ClickHouse
// Array(T). ARRAY is a keyword, so it is not an identifier.
func (p *Parser) isArrayTypeName() bool {
	return p.isUnquotedWord("ARRAY") && p.dialectAllows(dialect.Snowflake, dialect.ClickHouse)
}

// atPostfixArray reports whether the current token is the postfix ARRAY of
// "T ARRAY" or "T ARRAY[n]" (SQL standard, PostgreSQL).
func (p *Parser) atPostfixArray() bool {
	return p.isUnquotedWord("ARRAY") && p.dialectAllows(dialect.PostgreSQL, dialect.Redshift)
}

// typeParamsSimple reports whether the parenthesised group at the current
// token holds only what the plain type-parameter loop accepts: nothing, or
// comma-separated numbers (optionally signed) and identifiers. It consumes
// nothing.
func (p *Parser) typeParamsSimple() bool {
	i := 1
	if p.tokenAt(i).Token.Type == models.TokenTypeRParen {
		return true
	}
	for {
		t := p.tokenAt(i).Token.Type
		if (t == models.TokenTypeMinus || t == models.TokenTypePlus) && p.tokenAt(i+1).Token.Type == models.TokenTypeNumber {
			i++
			t = models.TokenTypeNumber
		}
		if t != models.TokenTypeNumber && t != models.TokenTypeIdentifier {
			return false
		}
		switch p.tokenAt(i + 1).Token.Type {
		case models.TokenTypeRParen:
			return true
		case models.TokenTypeComma:
			i += 2
		default:
			return false
		}
	}
}

// typeNameTokenSQL preserves every explicit type-name delimiter: PostgreSQL
// "char", for example, names a different type from the bare CHAR keyword.
func typeNameTokenSQL(tok models.Token) string {
	style := tok.Quote
	if style == 0 && tok.Type == models.TokenTypeDoubleQuotedString {
		style = '"'
	}
	if style == 0 {
		return tok.Value
	}
	return ast.QuoteNameWith(tok.Value, ast.QuotedName(style))
}

// typeWordClass groups first words of a data type by the words that may
// follow them.
type typeWordClass int

const (
	typeWordNone     typeWordClass = iota
	typeWordDouble                 // DOUBLE [PRECISION]
	typeWordChar                   // CHAR, CHARACTER, VARCHAR, NCHAR, NATIONAL: [VARYING] [CHARACTER SET x]
	typeWordTemporal               // TIMESTAMP, TIME: [(p)] WITH|WITHOUT TIME ZONE
	typeWordSigned                 // SIGNED, UNSIGNED: [INTEGER | INT]
	typeWordBit                    // BIT [VARYING]
)

// dataTypeWordClass classifies the first word of a data type. It allocates
// nothing and is a no-op for most words.
func (p *Parser) dataTypeWordClass(first string) typeWordClass {
	switch len(first) {
	case 3:
		if equalsUpper(first, "BIT") {
			return typeWordBit
		}
	case 4:
		switch {
		case equalsUpper(first, "CHAR"):
			return typeWordChar
		case equalsUpper(first, "TIME"):
			return typeWordTemporal
		}
	case 5:
		if equalsUpper(first, "NCHAR") {
			return typeWordChar
		}
	case 6:
		switch {
		case equalsUpper(first, "DOUBLE"):
			return typeWordDouble
		case equalsUpper(first, "SIGNED"):
			return typeWordSigned
		}
	case 7:
		if equalsUpper(first, "VARCHAR") {
			return typeWordChar
		}
	case 8:
		switch {
		case equalsUpper(first, "UNSIGNED"):
			return typeWordSigned
		case equalsUpper(first, "NATIONAL"):
			return typeWordChar
		}
	case 9:
		switch {
		case equalsUpper(first, "CHARACTER"):
			return typeWordChar
		case equalsUpper(first, "TIMESTAMP"):
			return typeWordTemporal
		}
	}
	return typeWordNone
}

// writeTypeWords appends the words that follow a type name of the given
// class, consuming them. Each word is matched only in the position where it
// is part of a type, so an alias or keyword after the type is left alone.
func (p *Parser) writeTypeWords(sb *strings.Builder, class typeWordClass, national bool) {
	write := func() {
		sb.WriteByte(' ')
		sb.WriteString(p.currentToken.Token.Value)
		p.advance()
	}
	cur := func(upper string) bool { return equalsUpper(p.currentToken.Token.Value, upper) }

	switch class {
	case typeWordDouble:
		if cur("PRECISION") {
			write()
		}
	case typeWordBit:
		if cur("VARYING") {
			write()
		}
	case typeWordSigned:
		if cur("INTEGER") || cur("INT") {
			write()
		}
	case typeWordChar:
		// MySQL: CHAR(10) CHARACTER SET utf8mb4 / CHARSET utf8mb4. The charset
		// name follows. This runs again after the length is parsed, so it only
		// fires when the next tokens really are CHARACTER SET or CHARSET.
		switch {
		case cur("CHARACTER") && p.peekValueIs(1, "SET") && p.peekAt(2).Token.Value != "":
			write() // CHARACTER
			write() // SET
			write() // charset name
			return
		case cur("CHARSET") && p.peekAt(1).Token.Value != "":
			write() // CHARSET
			write() // charset name
			return
		}
		// NATIONAL CHARACTER [VARYING], CHARACTER VARYING
		if national && (cur("CHARACTER") || cur("CHAR")) {
			write()
		}
		if cur("VARYING") {
			write()
		}
	case typeWordTemporal:
		// TIMESTAMP [(p)] WITH|WITHOUT TIME ZONE; WITH is a keyword token.
		if (cur("WITH") || cur("WITHOUT")) && p.peekValueIs(1, "TIME") && p.peekValueIs(2, "ZONE") {
			write() // WITH / WITHOUT
			write() // TIME
			write() // ZONE
		}
	}
}
