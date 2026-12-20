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

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// This file holds the BigQuery Standard SQL expression grammar that no other
// dialect shares. Every entry point is gated to the BigQuery dialect by its
// caller or by the predicate it starts with:
//
//	[1, 2, 3]                 array literal (parseBracketArrayLiteral)
//	ARRAY<STRING>['a']        typed array constructor
//	STRUCT(1 AS a, 'x')       struct constructor (a FunctionCall with aliased args)
//	STRUCT<a INT64>(1)        typed struct constructor
//	arr[OFFSET(0)]            subscripts OFFSET, ORDINAL (SAFE_OFFSET and
//	                          SAFE_ORDINAL are ordinary function calls)
//	x IN UNNEST(arr)          UNNEST as the right side of IN
//	UNNEST(arr) WITH OFFSET   position column of an UNNEST table function
//	SAFE_CAST(x AS INT64)     NULL-on-error cast
//	CAST(x AS ARRAY<INT64>)   ARRAY<..> and STRUCT<..> types
//	DATETIME '2024-01-01'     typed literals NUMERIC, BIGNUMERIC, DATETIME, JSON
//
// Strings ("..." as a string, r'..', b'..', rb'..', triple quotes) are lexed
// by the tokenizer; bigQueryStringIntroducer maps their markers to the
// literal prefix.

// bigQueryStringIntroducer returns the literal prefix for the Quote marker the
// tokenizer puts on a BigQuery r'..', b'..' or rb'..' string, or "" when the
// marker is not one of them.
func bigQueryStringIntroducer(marker rune) string {
	switch marker {
	case 'r':
		return "r"
	case 'b':
		return "b"
	case 'R', 'B':
		return "rb"
	}
	return ""
}

// bigQuerySourceIntroducer is bigQueryStringIntroducer with the order of a
// raw bytes introducer as written (br for marker 'B').
func bigQuerySourceIntroducer(marker rune) string {
	if marker == 'B' {
		return "br"
	}
	return bigQueryStringIntroducer(marker)
}

// isBigQueryStruct reports whether name is STRUCT in the BigQuery dialect.
func (p *Parser) isBigQueryStruct(name string) bool {
	return strings.EqualFold(name, "STRUCT") && p.IsBigQuery()
}

// isBigQuerySafeCast reports whether the current word is SAFE_CAST in the
// BigQuery dialect. The caller has already checked that '(' follows.
func (p *Parser) isBigQuerySafeCast() bool {
	tok := &p.currentToken.Token
	return tok.Quote == 0 && strings.EqualFold(tok.Value, "SAFE_CAST") && p.IsBigQuery()
}

// parseSafeCastExpression parses SAFE_CAST(expr AS type), which has the shape
// of CAST and returns NULL when the conversion fails.
func (p *Parser) parseSafeCastExpression() (*ast.CastExpression, error) {
	cast, err := p.parseCastLike(false)
	if err != nil {
		return nil, err
	}
	cast.Safe = true
	return cast, nil
}

// isBigQuerySubscriptOffset reports whether the current tokens are the
// OFFSET(..) or ORDINAL(..) index of a BigQuery array subscript. OFFSET is a
// reserved word, so the generic expression parser would reject it there.
func (p *Parser) isBigQuerySubscriptOffset() bool {
	if p.peekToken().Token.Type != models.TokenTypeLParen {
		return false
	}
	tok := &p.currentToken.Token
	if tok.Quote != 0 || (!strings.EqualFold(tok.Value, "OFFSET") && !strings.EqualFold(tok.Value, "ORDINAL")) {
		return false
	}
	return p.IsBigQuery()
}

// parseBigQuerySubscriptOffset parses OFFSET(i) or ORDINAL(i) as a function
// call named after the word.
func (p *Parser) parseBigQuerySubscriptOffset() (ast.Expression, error) {
	pos := p.currentLocation()
	name := p.currentToken.Token.Value
	p.advance() // Consume OFFSET / ORDINAL
	call, err := p.parseFunctionCall(name)
	if err != nil {
		return nil, err
	}
	if call.Pos.IsZero() {
		call.Pos = pos
	}
	call.EnsureExtras().BareName = true
	return call, nil
}

// isBigQueryUnnest reports whether the current tokens start UNNEST(..) in
// the BigQuery dialect.
func (p *Parser) isBigQueryUnnest() bool {
	tok := &p.currentToken.Token
	return tok.Quote == 0 && p.peekToken().Token.Type == models.TokenTypeLParen &&
		strings.EqualFold(tok.Value, "UNNEST") && p.IsBigQuery()
}

// checkBigQueryUnnest rejects UNNEST() with no array argument, which
// BigQuery refuses. Other dialects and other functions pass through.
func (p *Parser) checkBigQueryUnnest(call *ast.FunctionCall) error {
	if call == nil || len(call.Arguments) > 0 || !p.IsBigQuery() || !strings.EqualFold(call.Name, "UNNEST") {
		return nil
	}
	pos := call.Pos
	if pos.IsZero() {
		pos = p.currentLocation()
	}
	return goerrors.InvalidSyntaxError("UNNEST needs an array argument", pos, "")
}

// isBigQueryWithOffset reports whether the current tokens are the WITH OFFSET
// modifier of an UNNEST table function.
func (p *Parser) isBigQueryWithOffset(ref *ast.TableReference) bool {
	if ref.TableFunc == nil || !p.isType(models.TokenTypeWith) {
		return false
	}
	next := p.peekToken().Token
	return next.Type == models.TokenTypeOffset && p.IsBigQuery()
}

// parseBigQueryWithOffset parses WITH OFFSET [[AS] alias] after an UNNEST
// table function and its alias.
func (p *Parser) parseBigQueryWithOffset(ref *ast.TableReference) error {
	p.advance() // Consume WITH
	p.advance() // Consume OFFSET
	clause := &ast.WithOffsetClause{}
	tableModifiers(ref).WithOffset = clause
	switch {
	case p.isType(models.TokenTypeAs):
		p.advance() // Consume AS
		if !p.isIdentifier() || p.isReservedTopName() {
			return p.expectedError("alias after WITH OFFSET AS")
		}
	case !p.isIdentifier() || p.isReservedTopName():
		return nil
	}
	clause.Alias = p.currentToken.Token.Value
	clause.AliasQuote = p.currentNameQuote()
	p.advance()
	return nil
}

// isBigQueryTypedLiteralType reports whether name is a type that BigQuery
// accepts before a string, other than DATE, TIME and TIMESTAMP (which every
// dialect takes): DATETIME '2024-01-01 12:00:00', NUMERIC '1.5',
// BIGNUMERIC '1.5', JSON '{"a": 1}'.
func isBigQueryTypedLiteralType(name string) bool {
	switch len(name) {
	case 4:
		return strings.EqualFold(name, "JSON")
	case 7:
		return strings.EqualFold(name, "DECIMAL") || strings.EqualFold(name, "NUMERIC")
	case 8:
		return strings.EqualFold(name, "DATETIME")
	case 10:
		return strings.EqualFold(name, "BIGNUMERIC") || strings.EqualFold(name, "BIGDECIMAL")
	}
	return false
}

// parseBigQueryTypedStruct parses STRUCT<fields>(args). The name has been
// consumed; the current token is '<'.
func (p *Parser) parseBigQueryTypedStruct(name string, pos models.Location) (ast.Expression, error) {
	typeArgs, err := p.parseBigQueryTypeArgs(false)
	if err != nil {
		return nil, err
	}
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after STRUCT type")
	}
	call, err := p.parseFunctionCall(name)
	if err != nil {
		return nil, err
	}
	if call.Pos.IsZero() {
		call.Pos = pos
	}
	call.EnsureExtras().TypeArgs = typeArgs
	return call, nil
}

// parseBigQueryTypeArgs parses the <...> argument list of ARRAY or STRUCT in
// a type or constructor and returns its text, "<INT64>" or "<a INT64, b
// STRING>", with single spaces. The current token is '<'. The struct form is
// recognised by the caller's keyword only through the field syntax: a field
// is "name type" or just "type".
func (p *Parser) parseBigQueryTypeArgs(array bool) (string, error) {
	if err := p.enterRecursion(); err != nil {
		return "", err
	}
	defer p.leaveRecursion()
	var sb strings.Builder
	shared, err := p.writeBigQueryTypeArgs(&sb, array)
	if err != nil {
		return "", err
	}
	if shared {
		return "", p.expectedError("single > to close the type")
	}
	return sb.String(), nil
}

// writeBigQueryTypeArgs writes one <...> list to sb. It reports shared when
// the closing token was a ">>" that also closed the enclosing list, which the
// caller then must not close again.
func (p *Parser) writeBigQueryTypeArgs(sb *strings.Builder, array bool) (shared bool, err error) {
	sb.WriteByte('<')
	p.advance() // Consume <
	for first := true; ; first = false {
		if !first {
			if array {
				return false, p.expectedError("> after the single ARRAY element type")
			}
			sb.WriteString(", ")
		}
		// A field is "name type" when a second word follows the first one;
		// otherwise the first word starts the type (or the whole field).
		if !array && p.isBigQueryTypeWord() && p.peekIsBigQueryTypeWord() {
			sb.WriteString(typeNameTokenSQL(p.currentToken.Token))
			sb.WriteByte(' ')
			p.advance()
		}
		inner, err := p.writeBigQueryType(sb)
		if err != nil {
			return false, err
		}
		switch {
		case inner:
			// The element's ">>" closed this list too.
			sb.WriteByte('>')
			return false, nil
		case p.isType(models.TokenTypeComma):
			p.advance()
		case p.isType(models.TokenTypeGt):
			sb.WriteByte('>')
			p.advance()
			return false, nil
		case p.isType(models.TokenTypeShiftRight):
			sb.WriteByte('>')
			p.advance()
			return true, nil
		default:
			return false, p.expectedError(", or > in type")
		}
	}
}

// isBigQueryTypeWord reports whether the current token can be a type or
// field name word.
func (p *Parser) isBigQueryTypeWord() bool {
	return p.isType(models.TokenTypeArray) || p.isWordToken()
}

// peekIsBigQueryTypeWord reports whether the token after the current one is a
// type word.
func (p *Parser) peekIsBigQueryTypeWord() bool {
	next := p.peekToken().Token
	if next.Type == models.TokenTypeArray {
		return true
	}
	if next.Type == models.TokenTypeIdentifier || next.Type == models.TokenTypeDoubleQuotedString {
		return true
	}
	if next.Value == "" || next.Type == models.TokenTypeNumber {
		return false
	}
	c := next.Value[0]
	return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

// writeBigQueryType writes one type: a word with an optional (n, m)
// parameter list, or ARRAY<..> / STRUCT<..>. It reports shared like
// writeBigQueryTypeArgs.
func (p *Parser) writeBigQueryType(sb *strings.Builder) (shared bool, err error) {
	if !p.isBigQueryTypeWord() {
		return false, p.expectedError("data type")
	}
	word := typeNameTokenSQL(p.currentToken.Token)
	sb.WriteString(word)
	p.advance()
	switch {
	case p.isType(models.TokenTypeLt) && (strings.EqualFold(word, "ARRAY") || strings.EqualFold(word, "STRUCT")):
		if err := p.enterRecursion(); err != nil {
			return false, err
		}
		defer p.leaveRecursion()
		return p.writeBigQueryTypeArgs(sb, strings.EqualFold(word, "ARRAY"))
	case p.isType(models.TokenTypeLParen):
		sb.WriteByte('(')
		p.advance()
		value := false // the last token written was a parameter
		for !p.isType(models.TokenTypeRParen) {
			switch {
			case p.isType(models.TokenTypeComma):
				sb.WriteString(", ")
				value = false
			case p.isType(models.TokenTypeNumber), p.isWordToken():
				if value {
					// STRING(2 AS y) is written STRING(2ASy): the
					// words run together (noteClauseOrder).
					p.taintSpelling()
				}
				value = true
				sb.WriteString(p.currentToken.Token.Value)
			default:
				return false, p.expectedError("numeric type parameter")
			}
			p.advance()
		}
		sb.WriteByte(')')
		p.advance()
	}
	return false, nil
}
