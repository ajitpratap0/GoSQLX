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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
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
			if _, field := expr.(*ast.FieldAccessExpression); !field && p.sharedFieldBase(expr) {
				p.marks |= markSourceForms
			}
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
		case p.isType(models.TokenTypePeriod) && p.isSQLServerProperty() && !isRowValue(expr):
			// SQL Server CLR property of a value: (geography::Point(..)).Lat
			property, err := p.parseSQLServerProperty(expr, false, &fields)
			if err != nil {
				return nil, err
			}
			expr = property
		case p.isType(models.TokenTypePeriod):
			if !p.compositeFieldAccessAllowed(expr) && !(p.IsRedshift() && isSuperPath(expr)) && !p.sharedFieldBase(expr) {
				return nil, goerrors.UnsupportedFeatureError(
					fmt.Sprintf("composite field access (expr).field is not supported in %s", p.dialect),
					p.currentLocation(), "",
				)
			}
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			pos := p.currentLocation()
			p.advance() // Consume .
			wildcard := p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul)
			if !wildcard && !p.isIdentifier() && !p.isFieldLabelWord() {
				return nil, p.expectedError("field name or * after .")
			}
			field := &ast.FieldAccessExpression{
				Expr: expr, Field: p.currentToken.Token.Value,
				Quoted: p.isType(models.TokenTypeDoubleQuotedString), Pos: pos,
			}
			if q := p.currentIdentQuote(); q == '`' {
				field.QuoteStyle = q
			}
			expr = field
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
// method call on the value before it: .name( with a bare method name or a
// delimited one (.[STAsText]()).
func (p *Parser) isSQLServerMethodCall() bool {
	if !p.IsSQLServer() || p.peekTypeAt(2) != models.TokenTypeLParen {
		return false
	}
	name := p.peekToken().Token
	return name.Quote == 0 && isBareWord(name.Value) && p.peekTypeAt(1) != models.TokenTypeNumber ||
		p.isDelimitedNameAt(p.currentPos+1)
}

// isSQLServerProperty reports whether the current '.' selects a SQL Server
// CLR property of the value before it (.Lat, .[Lat]): a name that is not a
// T-SQL reserved word, not followed by '('. SQL Server rejects a reserved
// word (.select), a number, * and a variable after the dot.
func (p *Parser) isSQLServerProperty() bool {
	return p.IsSQLServer() && p.peekTypeAt(2) != models.TokenTypeLParen && p.isTSQLIndexNameAt(p.currentPos+1)
}

// isRowValue reports whether expr is a row value (a, b), which SQL Server
// has no member of: (a, b).c is a syntax error there.
func isRowValue(expr ast.Expression) bool {
	_, ok := expr.(*ast.TupleExpression)
	return ok
}

// isDelimitedNameAt reports whether token i is a delimited identifier:
// [name], "name" or `name`.
func (p *Parser) isDelimitedNameAt(i int) bool {
	if !p.isIdentifierAt(i) {
		return false
	}
	tok := &p.tokens[i]
	return tok.Token.Quote != 0 || isQuotedSpan(tok) || tok.Token.Type == models.TokenTypeDoubleQuotedString
}

// countField counts one more field selection in a chain, of which fields
// holds the count so far. Each selection nests the AST one level deeper, so
// the chain shares MaxRecursionDepth with the parser's own recursion and a
// long one reports the recursion depth error instead of building a tree too
// deep to walk or render.
func (p *Parser) countField(fields *int) error {
	*fields++
	if int(p.depth)+*fields > MaxRecursionDepth {
		return goerrors.RecursionDepthLimitError(int(p.depth)+*fields, MaxRecursionDepth, p.currentLocation(), "")
	}
	return nil
}

// parseSQLServerProperty parses .name after expr, a SQL Server CLR property;
// the current token is the '.'. The property counts toward fields (see
// countField).
func (p *Parser) parseSQLServerProperty(expr ast.Expression, bare bool, fields *int) (*ast.FieldAccessExpression, error) {
	if err := p.countField(fields); err != nil {
		return nil, err
	}
	pos := p.currentLocation()
	p.advance() // Consume .
	field := &ast.FieldAccessExpression{Expr: expr, Field: p.currentToken.Token.Value, Bare: bare, Pos: pos}
	p.setMemberQuote(field)
	p.advance() // Consume the property name
	return field, nil
}

// setMemberQuote records the delimiter of the current member name on field:
// "name" as before, and in SQL Server also [name], whose brackets SQL()
// keeps ("name" is a string when QUOTED_IDENTIFIER is OFF).
func (p *Parser) setMemberQuote(field *ast.FieldAccessExpression) {
	if p.isType(models.TokenTypeDoubleQuotedString) {
		field.Quoted = true
		return
	}
	if !p.IsSQLServer() || !p.isType(models.TokenTypeIdentifier) {
		return
	}
	switch q := p.currentToken.Token.Quote; q {
	case '[', '"':
		field.Quoted, field.QuoteStyle = true, q
	}
}

// parseMethodCall parses .name(args) after expr; the current token is the '.'
// and the tokens after it are a method name and '('.
func (p *Parser) parseMethodCall(expr ast.Expression, bare bool) (*ast.FieldAccessExpression, error) {
	pos := p.currentLocation()
	p.advance() // Consume .
	call := &ast.FieldAccessExpression{Expr: expr, Field: p.currentToken.Token.Value, IsCall: true, Bare: bare, Pos: pos}
	p.setMemberQuote(call)
	p.advance() // Consume the method name
	p.advance() // Consume (
	// v1.18 took a trailing comma in a SQL Server method call on a
	// parenthesized value ((x).f(1,)) and in other dialects, so only the
	// call-result form SQL Server gained since refuses it.
	args, err := p.parseMemberArgs(!(bare && p.IsSQLServer()))
	if err != nil {
		return nil, err
	}
	call.Args = args
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after method arguments")
	}
	p.advance() // Consume )
	return call, nil
}

// parseMemberArgs parses the comma-separated arguments of a method or static
// member call, after its '(' and up to (not including) the ')'. Unless
// trailingComma is set a comma must be followed by an argument: SQL Server
// rejects x::Foo(1,) and @g.STDistance(1,) (error 102).
func (p *Parser) parseMemberArgs(trailingComma bool) ([]ast.Expression, error) {
	if p.isType(models.TokenTypeRParen) {
		return nil, nil
	}
	var args []ast.Expression
	for {
		if trailingComma && len(args) > 0 && p.isType(models.TokenTypeRParen) {
			return args, nil
		}
		arg, err := p.parseMemberArg()
		if err != nil {
			return nil, err
		}
		args = append(args, arg)
		if !p.isType(models.TokenTypeComma) {
			return args, nil
		}
		p.advance() // Consume ,
	}
}

// parseMemberArg parses one argument of a method or static member call. In
// SQL Server the argument is a value: * and t.* are rejected, as SQL Server
// does (error 102, "Incorrect syntax near '*'"), in @g.STDistance(*) and
// geography::Point(*) alike. A bracketed name ([*]) is a column and stays.
func (p *Parser) parseMemberArg() (ast.Expression, error) {
	if p.duckDB() {
		arg, err := p.parseDuckDBArg()
		if err == nil {
			markDuckDBLambda(arg)
		}
		return arg, err
	}
	start := p.currentPos
	arg, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if p.IsSQLServer() && isStarArg(arg) && p.currentPos > start {
		if prev := p.tokens[p.currentPos-1].Token.Type; prev == models.TokenTypeAsterisk || prev == models.TokenTypeMul {
			return nil, goerrors.InvalidSyntaxError(
				"* is not a method or static member argument in SQL Server", p.tokens[p.currentPos-1].Start, "")
		}
	}
	return arg, nil
}

// isStarArg reports whether arg is the identifier * that a wildcard, bare or
// qualified (t.*), parses to.
func isStarArg(arg ast.Expression) bool {
	id, ok := arg.(*ast.Identifier)
	return ok && id != nil && id.Name == "*"
}

// parseCallResultAccess consumes member access written after the result of a
// call or cast, without parentheses around it. The current token is a '.'.
//
//	ClickHouse   tuple(1, 2).1                  element by position
//	Oracle       value(p).name, f(x).a.b        attribute of an object value
//	BigQuery     STRUCT(1 AS a).a, f(x)[0].b.*  field of a STRUCT value
//	Oracle       XMLAGG(..).getclobval()        method of an object value
//	SQL Server   @x.value('(/a)[1]', 'int')     method of an xml / CLR value
//	             geography::Point(1, 2, 4326).STDistance(g)
//	             geography::Point(1, 2, 4326).Lat, @g.Lat   CLR property
//
// Anything else is left alone, so a '.' the grammar does not accept here still
// reports the usual error.
func (p *Parser) parseCallResultAccess(expr ast.Expression) (ast.Expression, error) {
	properties := 0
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
		case p.isSQLServerProperty() && isCallResult(expr, true):
			property, err := p.parseSQLServerProperty(expr, true, &properties)
			if err != nil {
				return nil, err
			}
			expr = property
		case p.isOracleMemberAccess(expr):
			pos := p.currentLocation()
			p.advance() // Consume .
			expr = &ast.FieldAccessExpression{
				Expr: expr, Field: p.currentToken.Token.Value,
				Quoted: p.isType(models.TokenTypeDoubleQuotedString), Bare: true, Pos: pos,
			}
			p.advance() // Consume the attribute name
		case p.dialectTyped == dialect.BigQuery && isStructValue(expr), p.IsRedshift() && isSuperPath(expr), p.sharedFieldBase(expr):
			p.marks |= markSourceForms
			access, err := p.parseCompositeIndirection(expr)
			if err != nil {
				return nil, err
			}
			markBareAccess(access, expr)
			return access, nil
		default:
			return expr, nil
		}
	}
	return expr, nil
}

// isStructValue reports whether expr is a BigQuery value whose fields a '.'
// selects without parentheses: a call, a cast, an array element, an array or
// a prior access.
func isStructValue(expr ast.Expression) bool {
	switch x := expr.(type) {
	case *ast.FunctionCall, *ast.FieldAccessExpression, *ast.ArraySubscriptExpression:
		return true
	case *ast.CastExpression:
		return !x.DoubleColon // BigQuery has no :: operator
	}
	return false
}

// markBareAccess sets Bare on the field accesses of expr above base, which
// was written without parentheses.
func markBareAccess(expr, base ast.Expression) {
	for expr != base {
		switch x := expr.(type) {
		case *ast.FieldAccessExpression:
			x.Bare = true
			expr = x.Expr
		case *ast.ArraySubscriptExpression:
			expr = x.Array
		case *ast.ArraySliceExpression:
			expr = x.Array
		default:
			return
		}
	}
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

// parseSQLServerColon parses "::" after target in SQL Server, where it
// always selects a static member of a type (#1045): geography::Point(1, 2,
// 4326), s.MyType::Parse('x'), x::int, t.x::varchar(10). SQL Server has no
// "::" cast; it binds the name before "::" as a type, one-part or
// schema-qualified, even when a column of that name is in scope (error 243,
// "Type t.x is not a defined system type"). The current token is the "::".
//
// Earlier releases read "::" as a PostgreSQL cast in every dialect, so the
// type grammar they used decides what else stays accepted:
//
//   - On a target that is not a type name of one or two parts ('a'::int,
//     @v::int, (x)::int, f(x)::int, a chained x::int::text, db.s.T::M), which
//     SQL Server rejects, the member must be one that grammar took: a name
//     with unsigned numbers or names as arguments.
//   - A multi-word type spelling (x::double precision, x::character
//     varying(10), x::timestamp with time zone) stays a single member,
//     written back verbatim (StaticMemberExpression.Verbatim).
//
// "::" after a CLR property ((x).Lat::Foo) is rejected, as SQL Server does.
// With WithLegacyExpressionShapes every form that grammar accepts is the
// CastExpression it was, so legacy fingerprints keep their v1.18 bytes.
func (p *Parser) parseSQLServerColon(target ast.Expression) (ast.Expression, error) {
	if fa, ok := target.(*ast.FieldAccessExpression); ok && !fa.IsCall {
		// (x).Lat::Foo: SQL Server rejects "::" after a CLR property (error
		// 102), and no earlier release read a property in SQL Server.
		return nil, p.expectedError("end of expression after a CLR property, not ::")
	}
	colon := p.currentPos
	pos := p.currentLocation()
	state := p.snapshotState()
	p.advance() // Consume ::
	typeText, typeErr := p.parseDataType()
	typeEnd := p.currentPos
	p.seek(colon)
	p.restoreState(state)

	if typeErr == nil && p.legacyShapes {
		p.seek(typeEnd)
		return &ast.CastExpression{Expr: target, Type: typeText}, nil
	}
	if typeErr != nil && !p.isTypeNameReceiver(target, colon) {
		p.advance() // Consume ::
		_, err := p.parseDataType()
		return nil, err
	}
	verbatim := &ast.StaticMemberExpression{Target: target, Member: typeText, Verbatim: true, Pos: pos}
	if typeErr == nil {
		if end := p.staticMemberEnd(colon+1, typeEnd); end < typeEnd && !p.memberChainAt(end, typeEnd) {
			p.seek(typeEnd)
			return verbatim, nil
		}
	}
	member, err := p.parseStaticMember(target, pos)
	if err != nil && typeErr == nil {
		p.seek(typeEnd)
		p.restoreState(state)
		return verbatim, nil
	}
	return member, err
}

// isTypeNameReceiver reports whether target, which ends just before the
// "::" at token index colon, is a name SQL Server can read as a type: an
// identifier of one or two parts, bare, bracketed or quoted (x, [MyType],
// s.T, [s].[T]). SQL Server allows at most one prefix on a type name
// (error 117 for db.s.T::M).
func (p *Parser) isTypeNameReceiver(target ast.Expression, colon int) bool {
	if _, ok := target.(*ast.Identifier); !ok || colon < 1 || !isNameToken(p.tokens[colon-1].Token) {
		return false
	}
	if colon < 2 || p.tokens[colon-2].Token.Type != models.TokenTypePeriod {
		return true
	}
	return colon >= 3 && isNameToken(p.tokens[colon-3].Token) &&
		(colon < 4 || p.tokens[colon-4].Token.Type != models.TokenTypePeriod)
}

// isNameToken reports whether tok is an identifier, bare, bracketed or
// double-quoted, rather than a literal, a variable or punctuation.
func isNameToken(tok models.Token) bool {
	return tok.Type == models.TokenTypeIdentifier || tok.Type == models.TokenTypeDoubleQuotedString
}

// isStaticMemberNameAt reports whether token i can name a static member: an
// identifier, bare or delimited, a data type keyword (x::int) or a word that
// is not reserved in T-SQL.
func (p *Parser) isStaticMemberNameAt(i int) bool {
	if i >= len(p.tokens) {
		return false
	}
	tok := p.tokens[i].Token
	return isNameToken(tok) || isDataTypeKeywordToken(tok) || p.isTSQLIndexNameAt(i)
}

// staticMemberEnd returns the index of the token after the static member
// whose name is token i: after the name, or after its parenthesized
// arguments. It returns i when token i is not a member name, and limit when
// the member reaches limit or beyond. The caller only asks whether the member
// ends before limit, the end of the type the same tokens parsed as, so the
// scan stays within tokens the type grammar already read: a nested static
// call does not rescan the arguments of the calls inside it.
func (p *Parser) staticMemberEnd(i, limit int) int {
	if !p.isStaticMemberNameAt(i) {
		return i
	}
	i++
	if i >= limit || p.tokens[i].Token.Type != models.TokenTypeLParen {
		return min(i, limit)
	}
	depth := 0
	for ; i < limit; i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return i
}

// memberChainAt reports whether the tokens from i up to end are CLR member
// accesses (.Bar, .[Bar], .Bar(1)) that parseCallResultAccess reads after a
// static member: x::Foo.Bar is the property Bar of the static member Foo,
// which earlier releases read as the qualified type name Foo.Bar.
func (p *Parser) memberChainAt(i, end int) bool {
	if i >= end || p.tokens[i].Token.Type != models.TokenTypePeriod {
		return false
	}
	for ; i < end; i++ {
		if p.tokens[i].Token.Type == models.TokenTypePeriod && !p.isTSQLIndexNameAt(i+1) {
			return false
		}
	}
	return true
}

// parseStaticMember parses ::Member or ::Member(args) after target; the
// current token is the "::". The arguments are expressions, as SQL Server
// takes them: geography::Point(47.6, -122.3, 4326), x::Foo('a').
func (p *Parser) parseStaticMember(target ast.Expression, pos models.Location) (*ast.StaticMemberExpression, error) {
	p.advance() // Consume ::
	if !p.isStaticMemberNameAt(p.currentPos) {
		return nil, p.expectedError("static member name after ::")
	}
	tok := p.currentToken.Token
	member := &ast.StaticMemberExpression{Target: target, Member: tok.Value, MemberQuote: tok.Quote, Pos: pos}
	if member.MemberQuote == 0 && tok.Type == models.TokenTypeDoubleQuotedString {
		member.MemberQuote = '"'
	}
	p.advance() // Consume the member name
	if !p.isType(models.TokenTypeLParen) {
		member.Property = true
		return member, nil
	}
	p.advance() // Consume (
	args, err := p.parseMemberArgs(false)
	if err != nil {
		return nil, err
	}
	member.Args = args
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after static member arguments")
	}
	p.advance() // Consume )
	return member, nil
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
