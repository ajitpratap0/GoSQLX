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
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseCompositeIndirection consumes field selections and array subscripts
// after a parenthesized value: (f(x)).a, (row).*, (row).items[1].name.
// Qualified identifiers keep their existing representation and parse path.
//
// Field selection is gated by compositeFieldAccessAllowed (PostgreSQL,
// BigQuery, Generic, the default dialect and ClickHouse; Oracle attributes);
// array subscripts are accepted in every dialect, as before field selection
// existed.
func (p *Parser) parseCompositeIndirection(expr ast.Expression) (ast.Expression, error) {
	fields := 0
	for {
		switch {
		case p.isType(models.TokenTypePeriod) && p.isTupleElementAccess():
			// ClickHouse tuple element by position: (1, 'a').1
			pos := p.currentLocation()
			p.advance() // Consume .
			expr = &ast.FieldAccessExpression{Expr: expr, Field: p.currentToken.Token.Value, Pos: pos}
			p.advance() // Consume the element number
		case p.isType(models.TokenTypePeriod) && p.isSQLServerMethodCall():
			// SQL Server method call on a value: (subquery).value('.', 'type')
			call, err := p.parseMethodCall(expr, false)
			if err != nil {
				return nil, err
			}
			expr = call
		case p.isType(models.TokenTypePeriod):
			if !p.compositeFieldAccessAllowed(expr) {
				return nil, goerrors.UnsupportedFeatureError(
					fmt.Sprintf("composite field access (expr).field is not supported in %s", p.dialect),
					p.currentLocation(), "",
				)
			}
			fields++
			if p.depth+fields > MaxRecursionDepth {
				return nil, goerrors.RecursionDepthLimitError(
					p.depth+fields, MaxRecursionDepth, p.currentLocation(), "",
				)
			}
			pos := p.currentLocation()
			p.advance() // Consume .
			wildcard := p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul)
			if !wildcard && !p.isIdentifier() && !p.isFieldLabelWord() {
				return nil, p.expectedError("field name or * after .")
			}
			expr = &ast.FieldAccessExpression{
				Expr: expr, Field: p.currentToken.Token.Value,
				Quoted: p.isType(models.TokenTypeDoubleQuotedString), Pos: pos,
			}
			p.advance()
			if wildcard {
				if p.isType(models.TokenTypePeriod) || p.isType(models.TokenTypeLBracket) {
					return nil, p.expectedError("end of field selection after *")
				}
				return expr, nil
			}
		case p.isType(models.TokenTypeLBracket):
			var err error
			expr, err = p.parseArrayAccessExpression(expr)
			if err != nil {
				return nil, err
			}
		default:
			return expr, nil
		}
	}
}

// compositeFieldAccessAllowed reports whether the current '.' may select a
// field of expr, a parenthesized value or a field already selected from one.
// Beyond Capabilities.SupportsCompositeFieldAccess, ClickHouse reads
// (expr).name as tupleElement(expr, 'name'), and Oracle selects an object
// attribute with (expr).attribute; Oracle has no (expr).* and no field of a
// subquery or row value.
func (p *Parser) compositeFieldAccessAllowed(expr ast.Expression) bool {
	if p.Capabilities().SupportsCompositeFieldAccess || p.IsClickHouse() {
		return true
	}
	if !p.IsOracle() {
		return false
	}
	switch expr.(type) {
	case *ast.ParenthesizedExpression, *ast.FieldAccessExpression:
	default:
		return false
	}
	next := p.peekToken().Token.Type
	return next != models.TokenTypeAsterisk && next != models.TokenTypeMul
}

// isFieldLabelWord reports whether the current token is a bare word that may
// name a field after "." in (expr).field. Like PostgreSQL's ColLabel, this
// includes every keyword, reserved ones too: (a).order and (t).select are
// valid, because nothing but a field name can follow the dot. String, number
// and other literal tokens are excluded even when their text looks like a
// word ('abc' arrives with its quotes stripped).
func (p *Parser) isFieldLabelWord() bool {
	t := p.currentToken.Token.Type
	if t == models.TokenTypeNumber || t == models.TokenTypeEOF ||
		(t >= models.TokenRangeStringStart && t < models.TokenRangeStringEnd) {
		return false
	}
	return isBareWord(p.currentToken.Token.Value)
}

// isBareWord reports whether s has the shape of an unquoted SQL word: an
// ASCII letter or '_' followed by ASCII letters, digits or '_'. Keywords are
// ASCII, and a non-ASCII bare identifier already arrives as an identifier
// token, so the ASCII check is sufficient here.
func isBareWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_', c|0x20 >= 'a' && c|0x20 <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// isTupleElementAccess reports whether the current '.' selects a ClickHouse
// tuple element by its 1-based position: (1, 'a').1.
func (p *Parser) isTupleElementAccess() bool {
	if p.dialect != string(keywords.DialectClickHouse) {
		return false
	}
	next := p.peekToken().Token
	if next.Type != models.TokenTypeNumber || next.Value == "" {
		return false
	}
	// The lexer reads the 2.1 of tuple(..).2.1 as one number: each dot-separated
	// run of digits is a further element access.
	prevDot := true
	for i := 0; i < len(next.Value); i++ {
		c := next.Value[i]
		switch {
		case c >= '0' && c <= '9':
			prevDot = false
		case c == '.' && !prevDot:
			prevDot = true
		default:
			return false
		}
	}
	return !prevDot
}

// isSQLServerMethodCall reports whether the current '.' starts a SQL Server
// method call on the value before it: .name( with a bare method name.
func (p *Parser) isSQLServerMethodCall() bool {
	if !p.IsSQLServer() {
		return false
	}
	name := p.peekToken().Token
	return name.Quote == 0 && isBareWord(name.Value) && p.peekTypeAt(2) == models.TokenTypeLParen &&
		p.peekTypeAt(1) != models.TokenTypeNumber
}

// parseMethodCall parses .name(args) after expr; the current token is the '.'
// and the tokens after it are a method name and '('.
func (p *Parser) parseMethodCall(expr ast.Expression, bare bool) (*ast.FieldAccessExpression, error) {
	pos := p.currentLocation()
	p.advance() // Consume .
	name := p.currentToken.Token.Value
	quoted := p.isType(models.TokenTypeDoubleQuotedString)
	p.advance() // Consume the method name
	p.advance() // Consume (
	call := &ast.FieldAccessExpression{Expr: expr, Field: name, Quoted: quoted, IsCall: true, Bare: bare, Pos: pos}
	for !p.isType(models.TokenTypeRParen) {
		arg, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		call.Args = append(call.Args, arg)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after method arguments")
	}
	p.advance() // Consume )
	return call, nil
}

// parseCallResultAccess consumes member access written after the result of a
// call or cast, without parentheses around it. The current token is a '.'.
//
//	ClickHouse   tuple(1, 2).1                  element by position
//	Oracle       value(p).name, f(x).a.b        attribute of an object value
//	Oracle       XMLAGG(..).getclobval()        method of an object value
//	SQL Server   @x.value('(/a)[1]', 'int')     method of an xml / CLR value
//	             geography::Point(1, 2, 4326).STDistance(g)
//
// Anything else is left alone, so a '.' the grammar does not accept here still
// reports the usual error.
func (p *Parser) parseCallResultAccess(expr ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypePeriod) {
		switch {
		case p.isTupleElementAccess() && isCallResult(expr, false):
			pos := p.currentLocation()
			p.advance() // Consume .
			for _, elem := range strings.Split(p.currentToken.Token.Value, ".") {
				expr = &ast.FieldAccessExpression{Expr: expr, Field: elem, Bare: true, Pos: pos}
			}
			p.advance() // Consume the element number(s)
		case p.isSQLServerMethodCall() && isCallResult(expr, true), p.isOracleMethodCall(expr):
			call, err := p.parseMethodCall(expr, true)
			if err != nil {
				return nil, err
			}
			expr = call
		case p.isOracleMemberAccess(expr):
			pos := p.currentLocation()
			p.advance() // Consume .
			expr = &ast.FieldAccessExpression{
				Expr: expr, Field: p.currentToken.Token.Value,
				Quoted: p.isType(models.TokenTypeDoubleQuotedString), Bare: true, Pos: pos,
			}
			p.advance() // Consume the attribute name
		default:
			return expr, nil
		}
	}
	return expr, nil
}

// isOracleObjectValue reports whether expr is a value an Oracle attribute or
// method can be selected from without parentheses: a call or a prior access.
func (p *Parser) isOracleObjectValue(expr ast.Expression) bool {
	if p.dialect != string(keywords.DialectOracle) {
		return false
	}
	switch expr.(type) {
	case *ast.FunctionCall, *ast.FieldAccessExpression:
		return true
	}
	return false
}

// isOracleMemberAccess reports whether the current '.' selects an attribute,
// .name, of expr.
func (p *Parser) isOracleMemberAccess(expr ast.Expression) bool {
	if !p.isOracleObjectValue(expr) {
		return false
	}
	next := p.peekToken().Token
	return next.Type == models.TokenTypeDoubleQuotedString || next.Quote == 0 && isBareWord(next.Value) &&
		next.Type != models.TokenTypeNumber
}

// isOracleMethodCall reports whether the current '.' starts .name( on expr.
func (p *Parser) isOracleMethodCall(expr ast.Expression) bool {
	return p.isOracleMemberAccess(expr) && p.peekTypeAt(2) == models.TokenTypeLParen
}

// isStaticMemberCall reports whether the current '::' starts a SQL Server
// static member call on the type named by left: geography::Point(1, 2, 4326).
// SQL Server has no :: cast, so the call form is a member of a CLR type; a
// member that is a built-in type name followed by '(' stays a cast. left must
// name a CLR type (staticMemberReceiver): on a column, bare, bracketed or
// qualified (x, [x], t.x), x::Foo(1, 2) keeps v1.18's cast reading.
func (p *Parser) isStaticMemberCall(left ast.Expression) bool {
	if !p.IsSQLServer() {
		return false
	}
	if _, ok := left.(*ast.Identifier); !ok || !p.staticMemberReceiver(p.currentPos) {
		return false
	}
	name := p.peekToken().Token
	return name.Quote == 0 && isBareWord(name.Value) && p.peekTypeAt(2) == models.TokenTypeLParen &&
		!isTSQLBuiltinType(name.Value)
}

// isTSQLBuiltinType reports whether name is a built-in SQL Server type name.
func isTSQLBuiltinType(name string) bool {
	switch strings.ToLower(name) {
	case "bigint", "int", "smallint", "tinyint", "bit", "decimal", "numeric", "money", "smallmoney",
		"float", "real", "date", "datetime", "datetime2", "datetimeoffset", "smalldatetime", "time",
		"char", "varchar", "text", "nchar", "nvarchar", "ntext", "binary", "varbinary", "image",
		"xml", "uniqueidentifier", "sql_variant", "timestamp", "rowversion", "json", "vector":
		return true
	}
	return false
}

// parseStaticMemberCall parses ::Member(args) after the type target; the
// current token is the '::'.
func (p *Parser) parseStaticMemberCall(target ast.Expression) (ast.Expression, error) {
	call := &ast.StaticMemberExpression{Target: target, Pos: p.currentLocation()}
	p.advance() // Consume ::
	call.Member = p.currentToken.Token.Value
	p.advance() // Consume the member name
	p.advance() // Consume (
	for !p.isType(models.TokenTypeRParen) {
		arg, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		call.Args = append(call.Args, arg)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after static member arguments")
	}
	p.advance() // Consume )
	return call, nil
}

// isCallResult reports whether expr is a value a '.' member can follow
// without parentheses: a call, a cast, a static member call or an earlier
// member access, and (with variable set) a SQL Server variable.
func isCallResult(expr ast.Expression, variable bool) bool {
	switch x := expr.(type) {
	case *ast.FunctionCall, *ast.FieldAccessExpression, *ast.CastExpression, *ast.StaticMemberExpression:
		return true
	case *ast.LiteralValue:
		if variable && x != nil && x.Type == "placeholder" {
			s, ok := x.Value.(string)
			return ok && strings.HasPrefix(s, "@")
		}
	}
	return false
}
