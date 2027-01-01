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

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// The rarer parts of a function call. parseFunctionCall runs for every call
// and nests for f(g(x)), so they stay out of its code and its stack frame.

// argForm says what parseSpecialArg made of one argument of a call.
type argForm uint8

const (
	argPlain  argForm = iota // nothing special: the caller parses an expression
	argParsed                // the argument is returned
	argPushed                // it is on the scratch stack
	argWhole                 // it is on the scratch stack, and only , or ) may follow
	argLast                  // it is on the scratch stack and ends the list
)

// startsSpecialArg is the inline screen before parseSpecialArg: a named
// argument (f(a => 1)) or a word that one dialect reads as part of the call.
func (p *Parser) startsSpecialArg() bool {
	next := p.peekTypeAt(1)
	return next == models.TokenTypeRArrow || next == models.TokenTypeAssignment ||
		p.dialectTyped == dialect.BigQuery ||
		len(p.currentToken.Token.Value) == len("VARIADIC") && p.dialectTyped == dialect.PostgreSQL
}

// parseSpecialArg parses the current argument of funcName when it is more
// than an expression. quirky is hasQuirkyArgs(funcName); argBase is where the
// call's arguments start on the scratch stack. On an error the caller drops
// the stack back to argBase.
func (p *Parser) parseSpecialArg(funcName string, quirky bool, argBase int) (ast.Expression, argForm, error) {
	// Named argument form: `name => expr` (Snowflake FLATTEN,
	// BigQuery, Oracle, PostgreSQL procedural calls). Detect by a
	// bare identifier or keyword (FLATTEN's outer => / recursive =>)
	// immediately followed by =>. PostgreSQL also accepts the older
	// `name := expr`, read as the same NamedArgument (and written
	// back with =>).
	if next := p.peekTypeAt(1); (next == models.TokenTypeRArrow || next == models.TokenTypeAssignment) &&
		(p.isIdentifier() || p.isWordToken()) &&
		(next == models.TokenTypeRArrow || p.duckDB() || p.alterDialect(txnPostgres) && (p.isIdentifier() || p.isNonReservedKeyword())) {
		return nil, argWhole, p.pushNamedArgument()
	}
	if p.IsPostgreSQL() && p.postgresVariadicAhead() {
		return nil, argLast, p.pushPostgresVariadic() // VARIADIC must be the final argument.
	}
	if p.dialectTyped == dialect.BigQuery && p.isBigQueryRelationArg() {
		// BigQuery ML.PREDICT(MODEL m, TABLE t): a model or table
		// named as an argument.
		ka := &ast.KeywordArgument{Keyword: strings.ToUpper(p.currentToken.Token.Value), Comma: true, Pos: p.currentLocation()}
		p.advance() // MODEL / TABLE
		var err error
		if ka.Value, err = p.parseExpression(); err != nil {
			return nil, argWhole, err
		}
		p.exprPushOutOfLine(ka)
		return nil, argWhole, nil
	}
	if !quirky {
		return nil, argPlain, nil
	}
	first := len(p.exprScratch) == argBase
	switch {
	case first && p.isJSONArrayQuery(funcName):
		return p.parseJSONArrayQuery()
	case p.isBareSubqueryArg(funcName):
		// Oracle CURSOR/MULTISET and ClickHouse view: the query is
		// the argument, with no parentheses of its own.
		pos := p.currentLocation()
		sub, err := p.parseSubquery()
		if err != nil {
			return nil, argLast, err
		}
		p.exprPushOutOfLine(&ast.SubqueryExpression{Subquery: sub, Pos: pos, Bare: true})
		if !p.isType(models.TokenTypeRParen) {
			return nil, argLast, p.expectedError(")")
		}
		return nil, argLast, nil
	case first && p.isXMLElementNameArg(funcName):
		// XMLELEMENT(NAME foo, ...): the element name (see
		// parseXMLElementName).
		arg, err := p.parseXMLElementName()
		return arg, argParsed, err
	case !first && equalsUpper(funcName, "JSON_TRANSFORM") && p.jsonTailAllowed(funcName) && p.isJSONTransformOp():
		arg, err := p.pushJSONTransformOp()
		return arg, argPushed, err
	case p.isJSONObjectFunc(funcName):
		arg, err := p.parseJSONObjectArg()
		return arg, argParsed, err
	case p.IsSQLServer() && equalsUpper(funcName, "VECTOR_SEARCH") && p.isVectorArgument():
		arg, err := p.parseVectorArgument()
		return arg, argParsed, err
	case p.isOpenRowsetBulk(funcName):
		// SQL Server OPENROWSET(BULK 'path', options): BULK introduces
		// the file name.
		ka := &ast.KeywordArgument{Keyword: "BULK", Pos: p.currentLocation()}
		p.advance() // Consume BULK
		var err error
		ka.Value, err = p.parseExpression()
		return ka, argParsed, err
	}
	return nil, argPlain, nil
}

// pushNamedArgument parses name => expr or name := expr onto the scratch
// stack.
func (p *Parser) pushNamedArgument() error {
	arg := &ast.NamedArgument{
		Name: p.currentToken.Token.Value,
		Pos:  p.currentLocation(),
		Bare: p.currentToken.Token.Quote == 0 && !p.isType(models.TokenTypeDoubleQuotedString),
	}
	p.advance() // name
	arg.ColonEquals = p.isType(models.TokenTypeAssignment)
	arg.Equals = p.isType(models.TokenTypeEq)
	p.advance() // =>
	value, err := p.parseExpression()
	if err != nil {
		return err
	}
	arg.Value = value
	p.exprPushOutOfLine(arg)
	return nil
}

func (p *Parser) mayFinishSpecialArg(quirky bool) bool {
	return quirky || p.IsSnowflake() || p.duckDB() || p.isType(models.TokenTypeAs) && p.dialectTyped == dialect.ClickHouse
}

// finishSpecialArg reads what may follow an argument of a Snowflake or DuckDB
// call or of a function with quirky arguments, and returns the finished argument.
func (p *Parser) finishSpecialArg(funcName string, quirky, pushed bool, arg ast.Expression) (ast.Expression, error) {
	if p.isType(models.TokenTypeAs) && p.dialectTyped == dialect.ClickHouse {
		return p.parseClickHouseExpressionAlias(arg)
	}
	if p.duckDB() && isStarArg(arg) && p.isStarModifierStart() {
		// COLUMNS(* EXCLUDE (a)), struct_pack(t.* EXCLUDE (a))
		var err error
		if arg, err = p.parseStarModifiers(arg); err != nil {
			return nil, err
		}
	}
	if p.IsSnowflake() && !pushed {
		var err error
		if arg, err = p.snowflakeArgTail(funcName, arg); err != nil {
			return nil, err
		}
	}
	if !quirky {
		return arg, nil
	}
	if p.isWord("FORMAT") && p.jsonFormatAllowed(funcName) {
		return p.jsonArgumentFormat(funcName, arg)
	}
	if p.isType(models.TokenTypeAs) && (isXMLNamedArgFunc(funcName) || p.isBigQueryStruct(funcName)) {
		// XMLATTRIBUTES(col AS "name") / XMLFOREST(col AS name) /
		// BigQuery STRUCT(1 AS a)
		p.advance() // Consume AS
		if !p.isAliasAfterAS() {
			return nil, p.expectedError("name after AS")
		}
		arg = &ast.AliasedExpression{Expr: arg, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote()}
		p.advance()
	} else if p.dialectTyped == dialect.Oracle && equalsUpper(funcName, "XMLATTRIBUTES") &&
		(p.isIdentifier() || p.isQuotedIdentifierToken() && p.isWordToken()) {
		// Oracle XMLATTRIBUTES(col "name"): AS is optional there, and
		// the alias keeps being written without it (AliasBare).
		arg = &ast.AliasedExpression{Expr: arg, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote(), AliasBare: true}
		p.advance()
	}
	return arg, nil
}

// endArguments accepts the argument list when something other than , ) or
// ORDER follows its last argument arg, which is on top of the scratch stack:
// a clause that parseFunctionCall reads next, or one that belongs to arg.
func (p *Parser) endArguments(funcName string, quirky bool, arg ast.Expression, argBase int) error {
	switch {
	case p.isType(models.TokenTypeUsing) && p.mysqlMariaDBCharUsing(funcName):
	case p.isWord("SEPARATOR"): // MySQL GROUP_CONCAT SEPARATOR clause
	case p.jsonTailAllowed(funcName) && p.isJSONTailStart(): // JSON_VALUE(doc, path RETURNING type ...)
	case p.isBigQueryAggregateClause(), p.isType(models.TokenTypeLimit) && (p.bigQueryAggregateLimit(funcName) || p.mariaAggregateLimit(funcName)):
	case quirky && p.isClauseArgument(funcName):
		// JSON_TABLE(doc, path COLUMNS (...)), XMLTABLE(xpath PASSING x
		// COLUMNS ...): the argument and its clause words are one
		// argument.
		last, err := p.parseClauseArgument(funcName, arg, len(p.exprScratch)-argBase)
		if err != nil {
			return err
		}
		p.exprScratch[len(p.exprScratch)-1] = last
	default:
		return p.expectedError(", or )")
	}
	return nil
}

// parseBigQueryAggregateClause parses {IGNORE | RESPECT} NULLS and HAVING
// {MAX | MIN} y inside a BigQuery aggregate call.
func (p *Parser) parseBigQueryAggregateClause() (*ast.FunctionExtras, error) {
	bq := &ast.FunctionExtras{}
	if w := strings.ToUpper(p.currentToken.Token.Value); (w == "IGNORE" || w == "RESPECT") && p.peekTypeAt(1) == models.TokenTypeNulls {
		bq.NullsInside = w + " NULLS"
		p.advance() // IGNORE / RESPECT
		p.advance() // NULLS
	}
	if p.isType(models.TokenTypeHaving) {
		w := strings.ToUpper(p.peekToken().Token.Value)
		if w != "MAX" && w != "MIN" {
			p.advance()
			return nil, p.expectedError("MAX or MIN after HAVING")
		}
		p.advance() // HAVING
		p.advance() // MAX / MIN
		having, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		bq.HavingKind, bq.Having = w, having
	}
	return bq, nil
}

// parseCallOrderBy parses ORDER BY inside an aggregate's parentheses, or, with
// withinGroup, inside those of WITHIN GROUP (...). It stops before the token
// that ends the list.
func (p *Parser) parseCallOrderBy(funcName string, withinGroup bool) ([]ast.OrderByExpression, error) {
	p.advance() // Consume ORDER
	if !p.isType(models.TokenTypeBy) {
		return nil, p.expectedError("BY after ORDER")
	}
	p.advance() // Consume BY

	if p.isType(models.TokenTypeAll) && !withinGroup && p.dialectTyped == dialect.DuckDB {
		return p.duckDBAggregateOrderAll()
	}
	var list []ast.OrderByExpression
	for {
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		item := ast.OrderByExpression{Expression: expr, Ascending: true}
		if p.isType(models.TokenTypeAsc) {
			item.ExplicitAsc = p.duckDB() || p.dialectTyped == dialect.BigQuery || equalsUpper(funcName, "JSON_ARRAYAGG")
			p.advance() // Consume ASC
		} else if p.isType(models.TokenTypeDesc) {
			item.Ascending = false
			p.advance() // Consume DESC
		} else if p.isType(models.TokenTypeUsing) && p.IsPostgreSQL() {
			if err = p.readPostgresSortOperator(&item); err != nil {
				return nil, err
			}
		}
		if item.NullsFirst, err = p.parseNullsClause(); err != nil {
			return nil, err
		}
		list = append(list, item)

		switch {
		case p.isType(models.TokenTypeComma):
			p.advance()
			if p.duckDB() && p.isType(models.TokenTypeRParen) {
				return list, nil
			}
			continue
		case p.isType(models.TokenTypeRParen):
		case withinGroup:
			return nil, p.expectedError(", or )")
		case p.isWord("SEPARATOR"): // parseCallTail reads these clauses
		case p.jsonTailAllowed(funcName) && p.isJSONTailStart():
		case p.isType(models.TokenTypeLimit) && (p.IsBigQuery() || p.mariaAggregateLimit(funcName)):
		case p.duckDB() && p.isBigQueryAggregateClause():
		default:
			return nil, p.expectedError(", or )")
		}
		return list, nil
	}
}

// parseCallTail parses the clauses between a call's arguments and its closing
// parenthesis into call.
func (p *Parser) parseCallTail(funcName string, call *ast.FunctionCall) error {
	if p.isType(models.TokenTypeUsing) && p.mysqlMariaDBCharUsing(funcName) {
		return p.parseMySQLMariaDBCharUsing(call)
	}
	// BigQuery ARRAY_AGG / STRING_AGG(... LIMIT n).
	if p.isType(models.TokenTypeLimit) && p.dialectTyped == dialect.BigQuery {
		p.advance() // LIMIT
		limit, err := p.parseExpression()
		if err != nil {
			return err
		}
		call.EnsureExtras().Limit = limit
	}

	// JSON function clauses after the arguments: RETURNING type, WRAPPER,
	// ON EMPTY / ON ERROR handlers, PRETTY.
	if !p.isType(models.TokenTypeRParen) && p.jsonTailAllowed(funcName) && p.isJSONTailStart() {
		return p.parseJSONTailInto(funcName, call)
	}

	// Handle MySQL SEPARATOR clause (GROUP_CONCAT). It is kept apart from the
	// arguments: GROUP_CONCAT(a SEPARATOR '|') is not GROUP_CONCAT(a, '|').
	if p.isWord("SEPARATOR") {
		p.advance() // Consume SEPARATOR
		sep, err := p.parseSeparatorLiteral()
		if err != nil {
			return err
		}
		if sep != nil {
			call.EnsureExtras().Separator = sep
		}
	}

	if p.isType(models.TokenTypeLimit) && p.mariaAggregateLimit(funcName) {
		return p.parseMariaAggregateLimit(call.EnsureExtras())
	}
	return nil
}

// parseWithinGroup parses WITHIN GROUP (ORDER BY ...) after a call.
func (p *Parser) parseWithinGroup() ([]ast.OrderByExpression, error) {
	p.advance() // Consume WITHIN
	if !p.isType(models.TokenTypeGroup) {
		return nil, p.expectedError("GROUP after WITHIN")
	}
	p.advance() // Consume GROUP
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after WITHIN GROUP")
	}
	p.advance() // Consume (
	if !p.isType(models.TokenTypeOrder) {
		return nil, p.expectedError("ORDER BY in WITHIN GROUP")
	}
	list, err := p.parseCallOrderBy("", true)
	if err != nil {
		return nil, err
	}
	p.advance() // Consume )
	return list, nil
}

// parseFilterClause parses FILTER (WHERE condition) into call. DuckDB also
// takes the condition without WHERE.
func (p *Parser) parseFilterClause(call *ast.FunctionCall) error {
	p.advance() // Consume FILTER
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( after FILTER")
	}
	p.advance() // Consume (
	if p.isType(models.TokenTypeWhere) {
		p.advance() // Consume WHERE
	} else if p.duckDB() {
		call.EnsureExtras().FilterBare = true
	} else {
		return p.expectedError("WHERE after FILTER (")
	}
	filter, err := p.parseExpression()
	if err != nil {
		return err
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after FILTER condition")
	}
	p.advance() // Consume )
	call.Filter = filter
	return nil
}
