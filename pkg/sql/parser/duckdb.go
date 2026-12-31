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
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// This file holds the DuckDB grammar that no other dialect has: list, struct
// and map literals, keyword lambdas, chained method calls, FROM-first queries,
// PIVOT and UNPIVOT statements and row sampling. The shared parser calls into
// it only when Parser.duckDB is set.

// isSubqueryStart reports whether the current token, right after "(", starts
// a subquery: SELECT, WITH or, in DuckDB, one of its other query forms.
func (p *Parser) isSubqueryStart() bool {
	t := p.currentToken.Token.Type
	return t == models.TokenTypeSelect || t == models.TokenTypeWith || p.duckDB && p.isDuckDBQueryWord()
}

// isDuckDBQueryWord reports whether the current token starts one of DuckDB's
// queries that do not begin with SELECT, WITH, VALUES or "(": FROM t, PIVOT,
// UNPIVOT, TABLE t, DESCRIBE, SHOW and SUMMARIZE. The words are reserved.
func (p *Parser) isDuckDBQueryWord() bool { return p.isQueryWordAt(0) }

// isQueryWordAt is isDuckDBQueryWord for the token n places ahead.
func (p *Parser) isQueryWordAt(n int) bool {
	tok := p.peekAt(n).Token
	switch tok.Type {
	case models.TokenTypeFrom:
		return true
	case models.TokenTypeTable:
		next := p.peekAt(n + 1).Token.Type
		return next == models.TokenTypeIdentifier || next == models.TokenTypeDoubleQuotedString
	case models.TokenTypeSingleQuotedString, models.TokenTypeString, models.TokenTypeDoubleQuotedString:
		return false
	}
	return tok.Quote == 0 && (isDuckDBPivotWord(tok.Value) || isDuckDBShowWord(tok.Value))
}

// isQueryStartAt reports whether the token n places ahead starts any query.
func (p *Parser) isQueryStartAt(n int) bool {
	switch p.peekTypeAt(n) {
	case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeValues:
		return true
	}
	return p.isQueryWordAt(n)
}

func isDuckDBPivotWord(v string) bool {
	return equalsUpper(v, "PIVOT") || equalsUpper(v, "UNPIVOT") || equalsUpper(v, "PIVOT_WIDER") || equalsUpper(v, "PIVOT_LONGER")
}

func isDuckDBShowWord(v string) bool {
	return equalsUpper(v, "DESCRIBE") || equalsUpper(v, "DESC") || equalsUpper(v, "SHOW") || equalsUpper(v, "SUMMARIZE")
}

// parseDuckDBQuery parses a query in any of DuckDB's forms, with the set
// operations that follow it.
func (p *Parser) parseDuckDBQuery() (ast.Statement, error) {
	switch p.currentToken.Token.Type {
	case models.TokenTypeWith:
		return p.parseWithStatement()
	case models.TokenTypeSelect:
		p.advance() // Consume SELECT
		return p.parseSelectWithSetOperations()
	}
	if !p.isDuckDBQueryWord() {
		return p.parseQueryExpression("SELECT, FROM or WITH")
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	q, err := p.parseDuckDBQueryTerm()
	if err != nil {
		return nil, err
	}
	return p.parseSetOperationChain(q, false)
}

// parseDuckDBQueryTerm parses one query that starts at a query word (see
// isDuckDBQueryWord), without the set operations that follow it.
func (p *Parser) parseDuckDBQueryTerm() (ast.Statement, error) {
	switch {
	case p.isType(models.TokenTypeFrom), p.isType(models.TokenTypeTable):
		return p.parseDuckDBFromFirst()
	case isDuckDBPivotWord(p.currentToken.Token.Value):
		return p.parseDuckDBPivot()
	}
	return p.parseDuckDBShowQuery()
}

// parseDuckDBFromFirst parses a query that starts with its FROM clause:
//
//	FROM t [SELECT [DISTINCT] list] [WHERE ...] [GROUP BY ...] ...
//
// A query without SELECT returns every column, and so does TABLE t. The tree
// is that of the same query written SELECT list FROM t; Extras.DuckDB records
// the order.
func (p *Parser) parseDuckDBFromFirst() (ast.Statement, error) {
	pos := p.currentLocation()
	var from []ast.TableReference
	var joins []ast.JoinClause
	var name string
	var err error
	table := p.isType(models.TokenTypeTable)
	if table {
		p.advance() // Consume TABLE
		ref := ast.TableReference{}
		if ref.Name, ref.NameQuote, err = p.parseTableNameQuoted(); err != nil {
			return nil, err
		}
		name, from = ref.Name, []ast.TableReference{ref}
	} else if name, from, joins, err = p.parseFromClause(nil); err != nil {
		return nil, err
	}
	stmt := &ast.SelectStatement{Pos: pos, TableName: name, From: from, Joins: joins}
	duck := stmt.EnsureDuckDB()
	duck.FromFirst = true
	if !p.isType(models.TokenTypeSelect) {
		duck.NoSelect, duck.TableWord = true, table
		stmt.Columns = []ast.Expression{&ast.Identifier{Name: "*", Pos: pos}}
		return p.parseSelectRest(stmt)
	}
	p.advance() // Consume SELECT
	var word string
	if stmt.Distinct, word, stmt.DistinctOnColumns, err = p.parseDistinctModifier(); err != nil {
		return nil, err
	}
	if word != "" {
		stmt.Extras.DistinctWord = ast.DistinctSynonymOf(word)
	}
	if p.atDuckDBSelectListEnd() {
		return nil, p.expectedError("column expression")
	}
	if stmt.Columns, err = p.parseSelectColumnList(); err != nil {
		return nil, err
	}
	return p.parseSelectRest(stmt)
}

// parseDuckDBShowQuery parses DESCRIBE, SHOW or SUMMARIZE used as a query,
// SELECT * FROM (DESCRIBE t), up to the end of its parenthesis or statement.
// Its text is kept as written.
func (p *Parser) parseDuckDBShowQuery() (ast.Statement, error) {
	stmt := &ast.UtilityStatement{Kind: strings.ToUpper(p.currentToken.Token.Value), Pos: p.currentLocation()}
	start, depth := p.currentPos, 0
	for i := start; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
			continue
		case models.TokenTypeRParen:
			if depth--; depth >= 0 {
				continue
			}
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
		default:
			continue
		}
		stmt.Text = p.renderTokenRange(start, i)
		p.seek(i)
		return stmt, nil
	}
	stmt.Text = p.renderTokenRange(start, len(p.tokens))
	p.seek(len(p.tokens))
	return stmt, nil
}

// parseDuckDBPivot parses the statement forms of PIVOT and UNPIVOT; the
// current token is the keyword (PIVOT_WIDER and PIVOT_LONGER are synonyms):
//
//	PIVOT source [ON expr [IN (...)], ...] [USING aggregate [AS name], ...]
//	    [GROUP BY expr, ...] [ORDER BY ...] [LIMIT ...]
//	UNPIVOT source ON expr, ... [INTO NAME name VALUE name, ...]
//	    [ORDER BY ...] [LIMIT ...]
func (p *Parser) parseDuckDBPivot() (ast.Statement, error) {
	v := p.currentToken.Token.Value
	stmt := &ast.PivotStatement{Pos: p.currentLocation()}
	switch {
	case equalsUpper(v, "UNPIVOT"):
		stmt.Unpivot = true
	case equalsUpper(v, "PIVOT_LONGER"):
		stmt.Unpivot, stmt.LongKeyword = true, true
	case equalsUpper(v, "PIVOT_WIDER"):
		stmt.LongKeyword = true
	}
	p.advance() // Consume the keyword
	source, joins, err := p.parseFromItem()
	if err != nil {
		return nil, err
	}
	stmt.Source = source
	if stmt.Joins, err = p.parseJoinClauses(source, joins); err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeOn) {
		p.advance() // Consume ON
		if stmt.On, err = p.parseSelectColumnList(); err != nil {
			return nil, err
		}
	} else if stmt.Unpivot {
		return nil, p.expectedError("ON after the UNPIVOT table")
	}
	if stmt.Unpivot {
		if err := p.parseDuckDBUnpivotInto(stmt); err != nil {
			return nil, err
		}
	} else {
		if p.isType(models.TokenTypeUsing) {
			p.advance() // Consume USING
			if stmt.Using, err = p.parseSelectColumnList(); err != nil {
				return nil, err
			}
		}
		if p.isType(models.TokenTypeGroup) {
			tmp := &ast.SelectStatement{}
			if stmt.GroupBy, err = p.parseGroupByClause(tmp); err != nil {
				return nil, err
			}
		}
	}
	if p.isQueryTailStart() {
		tail := &ast.SetOperation{}
		if err := p.parseQueryTail(tail); err != nil {
			return nil, err
		}
		stmt.Tail = tail.Tail
	}
	return stmt, nil
}

// parseDuckDBUnpivotInto parses the optional INTO NAME n VALUE v [, ...] of
// an UNPIVOT statement.
func (p *Parser) parseDuckDBUnpivotInto(stmt *ast.PivotStatement) error {
	if !p.isType(models.TokenTypeInto) {
		return nil
	}
	p.advance() // Consume INTO
	if !p.isUnquotedWord("NAME") {
		return p.expectedError("NAME after INTO")
	}
	p.advance() // Consume NAME
	name, err := p.parseDuckDBNameIdent()
	if err != nil {
		return err
	}
	stmt.NameColumn = name
	if !p.isUnquotedWord("VALUE") {
		return p.expectedError("VALUE after the NAME column")
	}
	p.advance() // Consume VALUE
	for {
		if name, err = p.parseDuckDBNameIdent(); err != nil {
			return err
		}
		stmt.ValueColumns = append(stmt.ValueColumns, name)
		if !p.isType(models.TokenTypeComma) {
			return nil
		}
		p.advance() // Consume ,
	}
}

// parseDuckDBNameIdent parses one unqualified name.
func (p *Parser) parseDuckDBNameIdent() (*ast.Identifier, error) {
	if !p.isIdentifier() && !p.isNonReservedKeyword() && !p.isKeywordColumnName() {
		return nil, p.expectedError("column name")
	}
	ident := p.currentColumnIdent()
	p.advance()
	return ident, nil
}

// isAliasPrefix reports whether the current tokens are the "name :" of
// DuckDB's alias written first: SELECT total: a + b FROM x: t.
func (p *Parser) isAliasPrefix() bool {
	return p.peekTypeAt(1) == models.TokenTypeColon && (p.isIdentifier() || p.isNonReservedKeyword())
}

// parseDuckDBPrefixedTable parses "alias : table", with parse reading the
// table reference. The tree is that of "table AS alias".
func (p *Parser) parseDuckDBPrefixedTable(parse func() (ast.TableReference, error)) (ast.TableReference, error) {
	alias, quote := p.currentToken.Token.Value, p.currentNameQuote()
	p.advance() // Consume the alias
	p.advance() // Consume :
	if p.isAliasPrefix() {
		return ast.TableReference{}, p.expectedError("table name after the alias")
	}
	ref, err := parse()
	if err != nil {
		return ref, err
	}
	if ref.Alias != "" {
		return ref, p.expectedError("a table with one alias")
	}
	ref.Alias, ref.AliasQuote = alias, quote
	return ref, nil
}

// atDuckDBSelectListEnd reports whether the current token ends a select list,
// after which DuckDB allows a trailing comma.
func (p *Parser) atDuckDBSelectListEnd() bool {
	if p.atOperandEnd() {
		// left(a, 1) and right(a, 1) are calls.
		return p.peekTypeAt(1) != models.TokenTypeLParen ||
			!p.isType(models.TokenTypeLeft) && !p.isType(models.TokenTypeRight)
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypeUsing, models.TokenTypeInto:
		return true
	}
	return p.isUnquotedWord("QUALIFY") || p.isUnquotedWord("WINDOW")
}

// parseDuckDBSelectItem parses one item of a select list: an expression, a
// wildcard with its modifiers and an optional pattern, and an alias before
// ("total: a + b") or after the expression.
func (p *Parser) parseDuckDBSelectItem() (ast.Expression, error) {
	if p.isAliasPrefix() {
		alias, quote := p.currentToken.Token.Value, p.currentNameQuote()
		p.advance() // Consume the alias
		p.advance() // Consume :
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		return &ast.AliasedExpression{Expr: expr, Alias: alias, AliasQuote: quote, AliasFirst: true}, nil
	}
	expr, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if isStarArg(expr) && p.isStarModifierStart() {
		if expr, err = p.parseStarModifiers(expr); err != nil {
			return nil, err
		}
		// * EXCLUDE (a) LIKE 'b%'
		next, kind, err := p.parseComparisonSuffix(expr, false)
		if err != nil {
			return nil, err
		}
		if kind != suffixNone {
			expr = next
		}
	}
	if p.isType(models.TokenTypeComma) {
		return expr, nil
	}
	as := p.isType(models.TokenTypeAs)
	if as {
		p.advance() // Consume AS
	}
	if p.isType(models.TokenTypeSingleQuotedString) || p.isType(models.TokenTypeString) {
		alias, quote, literal := p.parseStringAlias()
		return &ast.AliasedExpression{Expr: expr, Alias: alias, AliasQuote: quote, AliasLiteral: literal, AliasBare: !as}, nil
	}
	if as {
		// Any word may follow AS, reserved ones included.
		if !p.isAliasAfterAS() && !p.isWordToken() {
			return nil, p.expectedError("alias name after AS")
		}
	} else if !p.canBeAlias() || p.isSelectAliasRefused() || p.isDuckDBQueryWord() {
		return expr, nil
	}
	alias := &ast.AliasedExpression{Expr: expr, Alias: p.currentToken.Token.Value, AliasQuote: p.aliasNameQuote(), AliasBare: !as && p.aliasKeepsAS()}
	p.advance()
	return alias, nil
}

// parseDuckDBStarModifiers parses the modifiers of a wildcard, in this order:
// EXCLUDE (or EXCEPT) names, REPLACE expressions and RENAME pairs. Each list
// of one item may be written without parentheses.
func (p *Parser) parseDuckDBStarModifiers(star ast.Expression) (ast.Expression, error) {
	se := &ast.StarExpression{Star: star}
	if p.isType(models.TokenTypeExclude) || p.isUnquotedWord("EXCLUDE") || p.isType(models.TokenTypeExcept) {
		se.ExcludeKeyword = strings.ToUpper(p.currentToken.Token.Value)
		p.advance() // Consume EXCLUDE / EXCEPT
		err := p.parseDuckDBItems(func() error {
			name, err := p.parseDuckDBColumnName()
			if err == nil {
				se.Exclude = append(se.Exclude, name)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	if (p.isType(models.TokenTypeReplace) || p.isUnquotedWord("REPLACE")) && p.isStarModifierStart() {
		p.advance() // Consume REPLACE
		err := p.parseDuckDBItems(func() error {
			e, err := p.parseExpression()
			if err != nil {
				return err
			}
			name, err := p.parseDuckDBAsName()
			if err == nil {
				se.Replace = append(se.Replace, &ast.AliasedExpression{Expr: e, Alias: name})
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	if p.isUnquotedWord("RENAME") && p.isStarModifierStart() {
		p.advance() // Consume RENAME
		err := p.parseDuckDBItems(func() error {
			column, err := p.parseDuckDBColumnName()
			if err != nil {
				return err
			}
			name, err := p.parseDuckDBAsName()
			if err == nil {
				se.Rename = append(se.Rename, ast.StarRename{Column: column, Alias: name})
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return se, nil
}

// parseDuckDBItems parses "( item, ... [,] )", or one item written without
// the parentheses.
func (p *Parser) parseDuckDBItems(item func() error) error {
	if !p.isType(models.TokenTypeLParen) {
		return item()
	}
	p.advance() // Consume (
	for {
		if err := item(); err != nil {
			return err
		}
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
			if !p.isType(models.TokenTypeRParen) {
				continue
			}
		}
		if !p.isType(models.TokenTypeRParen) {
			return p.expectedError(", or )")
		}
		p.advance() // Consume )
		return nil
	}
}

// parseDuckDBColumnName parses a possibly qualified column name of a wildcard
// modifier; a string literal names a column too.
func (p *Parser) parseDuckDBColumnName() (string, error) {
	name := ""
	for {
		if !p.isIdentifier() && !p.isNonReservedKeyword() && !p.isKeywordColumnName() && !p.isStringLiteral() {
			return "", p.expectedError("column name")
		}
		name += p.currentToken.Token.Value
		p.advance()
		if !p.isType(models.TokenTypePeriod) {
			return name, nil
		}
		p.advance() // Consume .
		name += "."
	}
}

// parseDuckDBAsName parses "AS name".
func (p *Parser) parseDuckDBAsName() (string, error) {
	if !p.isType(models.TokenTypeAs) {
		return "", p.expectedError("AS")
	}
	p.advance() // Consume AS
	if !p.isAliasAfterAS() {
		return "", p.expectedError("name after AS")
	}
	name := p.currentToken.Token.Value
	p.advance()
	return name, nil
}

// isUsingSample reports whether the current tokens are USING SAMPLE.
func (p *Parser) isUsingSample() bool {
	return p.isType(models.TokenTypeUsing) && p.peekValueIs(1, "SAMPLE")
}

// parseDuckDBUsingSample parses the USING SAMPLE clause of a query, which
// samples its result.
func (p *Parser) parseDuckDBUsingSample(s *ast.SelectStatement) error {
	p.advance() // Consume USING
	sample, err := p.parseDuckDBSample()
	if err != nil {
		return err
	}
	s.EnsureDuckDB().Sample = sample
	return nil
}

// parseDuckDBSample parses a row-sampling clause; the current token is
// TABLESAMPLE or SAMPLE:
//
//	size [(method [, seed])]
//	[method] (size) [REPEATABLE (seed)]
//
// where size is a number followed by %, PERCENT, ROWS or nothing. Both forms
// give the tree of the second one.
func (p *Parser) parseDuckDBSample() (*ast.TableSampleClause, error) {
	clause := &ast.TableSampleClause{Keyword: strings.ToUpper(p.currentToken.Token.Value), AfterAlias: true, Pos: p.currentLocation()}
	p.advance() // Consume TABLESAMPLE / SAMPLE
	size := func() error {
		if !p.isNumericLiteral() {
			return p.expectedError("sample size")
		}
		n, err := p.parsePrimaryExpression()
		if err != nil {
			return err
		}
		clause.Args = []ast.Expression{n}
		switch {
		case p.isType(models.TokenTypeMod), p.isTokenMatch("PERCENT"):
			clause.Unit, clause.PercentSign = "PERCENT", p.isType(models.TokenTypeMod)
			p.advance()
		case p.isTokenMatch("ROWS"):
			clause.Unit = "ROWS"
			p.advance()
		}
		return nil
	}
	closeParen := func() error {
		if !p.isType(models.TokenTypeRParen) {
			return p.expectedError(")")
		}
		p.advance() // Consume )
		return nil
	}
	seed := func() error {
		if !p.isNumericLiteral() {
			return p.expectedError("sample seed")
		}
		clause.SeedKeyword = "REPEATABLE"
		var err error
		clause.Seed, err = p.parsePrimaryExpression()
		return err
	}
	if p.isNumericLiteral() {
		clause.SizeFirst = true
		if err := size(); err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeLParen) {
			return clause, nil
		}
		p.advance() // Consume (
		if !p.isWordToken() {
			return nil, p.expectedError("sampling method")
		}
		clause.Method = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
			if err := seed(); err != nil {
				return nil, err
			}
		}
		return clause, closeParen()
	}
	if !p.isType(models.TokenTypeLParen) && p.isWordToken() {
		clause.Method = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
	}
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("sample size")
	}
	p.advance() // Consume (
	if err := size(); err != nil {
		return nil, err
	}
	if err := closeParen(); err != nil {
		return nil, err
	}
	if p.isTokenMatch("REPEATABLE") && p.peekTypeAt(1) == models.TokenTypeLParen {
		p.advance() // Consume REPEATABLE
		p.advance() // Consume (
		if err := seed(); err != nil {
			return nil, err
		}
		return clause, closeParen()
	}
	return clause, nil
}

// isDuckDBMatchOperator reports whether the current token is one of the
// regular expression operators, which DuckDB reads at the level of its other
// symbolic operators, not as comparisons.
func (p *Parser) isDuckDBMatchOperator() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeTilde, models.TokenTypeTildeAsterisk,
		models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk:
		return true
	}
	return false
}

// parseDuckDBArrowTail parses the -> operators after a comparison. -> binds
// looser than the comparisons and tighter than NOT, and is both the JSON
// extraction operator and the arrow of a lambda, x -> x + 1. It is marked as a
// lambda when its left side can be a parameter list and its right side is not
// a constant path.
func (p *Parser) parseDuckDBArrowTail(left ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeArrow) {
		pos := p.currentLocation()
		p.advance() // Consume ->
		right, err := p.parseComparisonExpression()
		if err != nil {
			return nil, err
		}
		_, constant := right.(*ast.LiteralValue)
		left = &ast.BinaryExpression{Left: left, Operator: "->", Right: right, Lambda: !constant && isLambdaParameters(left), Pos: pos}
	}
	return left, nil
}

// isLambdaParameters reports whether e is a name or a parenthesized list of
// names.
func isLambdaParameters(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return x.Table == "" && x.Name != "*"
	case *ast.ParenthesizedExpression:
		id, ok := x.Expr.(*ast.Identifier)
		return ok && isLambdaParameters(id)
	case *ast.TupleExpression:
		for _, item := range x.Expressions {
			if id, ok := item.(*ast.Identifier); !ok || !isLambdaParameters(id) {
				return false
			}
		}
		return len(x.Expressions) > 0
	}
	return false
}

// parseDuckDBPostfixExpression parses an operand and the AT TIME ZONE and
// COLLATE suffixes after it.
func (p *Parser) parseDuckDBPostfixExpression() (ast.Expression, error) {
	operand, err := p.parseDuckDBOperand()
	if err != nil {
		return nil, err
	}
	if t := p.currentToken.Token.Type; t == models.TokenTypeCollate || t == models.TokenTypeIdentifier {
		return p.parsePostfixOperators(operand)
	}
	return operand, nil
}

// parseDuckDBOperand parses a primary expression and the suffixes that bind
// tighter than every operator: casts, subscripts, struct fields, method calls
// and the factorial "!".
func (p *Parser) parseDuckDBOperand() (ast.Expression, error) {
	operand, err := p.parseDuckDBPrimary()
	if err != nil {
		return nil, err
	}
	fields := 0
	for {
		switch p.currentToken.Token.Type {
		case models.TokenTypeDoubleColon:
			if operand, err = p.parsePostfixCasts(operand); err != nil {
				return nil, err
			}
		case models.TokenTypeLBracket:
			if operand, err = p.parseDuckDBSubscripts(operand); err != nil {
				return nil, err
			}
		case models.TokenTypePeriod:
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			if operand, err = p.parseDuckDBField(operand); err != nil {
				return nil, err
			}
		case models.TokenTypeExclamationMark:
			if p.peekTypeAt(1) == models.TokenTypeExclamationMark && p.nextAdjacent(1) {
				return operand, nil // !! is not a DuckDB operator
			}
			operand = &ast.UnaryExpression{Operator: ast.PGPostfixFactorial, Expr: operand, Pos: p.currentLocation()}
			p.advance() // Consume !
		default:
			return operand, nil
		}
	}
}

// parseDuckDBField parses ".name", ".*" or the method call ".name(args)"
// after base; x.f(y) is f(x, y).
func (p *Parser) parseDuckDBField(base ast.Expression) (ast.Expression, error) {
	next := p.peekTypeAt(1)
	name := next == models.TokenTypeIdentifier || next == models.TokenTypeDoubleQuotedString ||
		next.IsKeyword() && isBareWord(p.peekAt(1).Token.Value)
	if name && p.peekTypeAt(2) == models.TokenTypeLParen {
		return p.parseMethodCall(base, true)
	}
	pos := p.currentLocation()
	p.advance() // Consume .
	star := next == models.TokenTypeAsterisk || next == models.TokenTypeMul
	if !name && !star {
		return nil, p.expectedError("field name or * after .")
	}
	field := &ast.FieldAccessExpression{Expr: base, Field: p.currentToken.Token.Value, Bare: true, Pos: pos}
	if star {
		field.Field = "*"
	} else {
		p.setMemberQuote(field)
	}
	p.advance() // Consume the name or *
	return field, nil
}

// parseDuckDBSubscripts parses the subscripts and slices after base: l[1],
// l[2:], l[1:4:2], l[:-:2]. A slice end written "-" is an open end.
func (p *Parser) parseDuckDBSubscripts(base ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeLBracket) {
		p.advance() // Consume [
		part := func() (ast.Expression, error) {
			if p.isType(models.TokenTypeColon) || p.isType(models.TokenTypeRBracket) {
				return nil, nil
			}
			return p.parseExpression()
		}
		first, err := part()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeColon) {
			if first == nil {
				return nil, p.expectedError("list index or slice")
			}
			if !p.isType(models.TokenTypeRBracket) {
				return nil, p.expectedError("]")
			}
			p.advance() // Consume ]
			sub := ast.GetArraySubscriptExpression()
			p.noteExprDraw(sub)
			sub.Array = base
			sub.Indices = append(sub.Indices, first)
			base = sub
			continue
		}
		p.advance() // Consume :
		slice := ast.GetArraySliceExpression()
		p.noteExprDraw(slice)
		slice.Array, slice.Start = base, first
		if next := p.peekTypeAt(1); p.isType(models.TokenTypeMinus) && (next == models.TokenTypeColon || next == models.TokenTypeRBracket) {
			slice.OpenEnd = true
			p.advance() // Consume -
		} else if slice.End, err = part(); err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeColon) {
			p.advance() // Consume :
			if slice.Step, err = part(); err != nil {
				return nil, err
			}
		}
		if !p.isType(models.TokenTypeRBracket) {
			return nil, p.expectedError("]")
		}
		p.advance() // Consume ]
		base = slice
	}
	return base, nil
}

// parseDuckDBPrimary parses the primary expressions that only DuckDB has and
// leaves every other one to parsePrimaryExpression.
func (p *Parser) parseDuckDBPrimary() (ast.Expression, error) {
	pos := p.currentLocation()
	switch p.currentToken.Token.Type {
	case models.TokenTypeLParen:
		return p.parseDuckDBParen()
	case models.TokenTypeLBracket:
		return p.parseDuckDBList()
	case models.TokenTypeLBrace:
		return p.parseDuckDBEntries(false)
	case models.TokenTypeSharp:
		n, err := strconv.Atoi(p.peekAt(1).Token.Value)
		if err != nil || p.peekTypeAt(1) != models.TokenTypeNumber {
			break
		}
		p.advance() // Consume #
		p.advance() // Consume the number
		return &ast.PositionalReference{Position: n, Pos: pos}, nil
	case models.TokenTypeAsterisk, models.TokenTypeMul:
		if p.peekValueIs(1, "COLUMNS") && p.peekTypeAt(2) == models.TokenTypeLParen {
			p.advance() // Consume *
			return p.parseDuckDBPrefix(ast.Unpack, pos, p.parseUnaryOperand)
		}
	case models.TokenTypeTilde:
		p.advance() // Consume ~
		return p.parseDuckDBPrefix(ast.PGBitwiseNot, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeExclamationMark:
		p.advance() // Consume !
		return p.parseDuckDBPrefix(ast.BangNot, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeAtSign:
		p.advance() // Consume @
		return p.parseDuckDBPrefix(ast.PGAbs, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeIdentifier:
		if p.currentToken.Token.Quote != 0 {
			break
		}
		switch v := p.currentToken.Token.Value; {
		case len(v) == len("MAP") && equalsUpper(v, "MAP") && p.peekTypeAt(1) == models.TokenTypeLBrace:
			p.advance() // Consume MAP
			return p.parseDuckDBEntries(true)
		case len(v) == len("LAMBDA") && equalsUpper(v, "LAMBDA"):
			return p.parseDuckDBLambda()
		}
	case models.TokenTypeSingleQuotedString, models.TokenTypeString:
		if next := p.peekAt(1); next.Token.Type == p.currentToken.Token.Type && next.Start.Line > p.currentToken.End.Line {
			return p.parseDuckDBStringParts()
		}
	case models.TokenTypeCase, models.TokenTypeCast, models.TokenTypeInterval, models.TokenTypeArray,
		models.TokenTypeExists, models.TokenTypeRow, models.TokenTypeValues, models.TokenTypeGrouping:
	default:
		if p.isDuckDBName() {
			// parseIdentifierPrimary reads the name from the current token.
			tok := *p.currentToken
			tok.Token.Type = models.TokenTypeIdentifier
			p.currentToken = &tok
			return p.parseIdentifierPrimary()
		}
	}
	return p.parsePrimaryExpression()
}

// parseDuckDBStringParts parses string literals on successive lines, which
// SQL joins into one: 'a'
// 'b' is 'ab'.
func (p *Parser) parseDuckDBStringParts() (ast.Expression, error) {
	lit, ok := p.parseStringLiteralExpr().(*ast.LiteralValue)
	if !ok {
		return nil, p.expectedError("string literal")
	}
	for p.isType(models.TokenTypeSingleQuotedString) || p.isType(models.TokenTypeString) {
		text, _ := lit.Value.(string)
		lit.Value = text + p.currentToken.Token.Value
		p.advance()
	}
	return lit, nil
}

// parseDuckDBPrefix parses the operand of a prefix operator that has been
// consumed.
func (p *Parser) parseDuckDBPrefix(op ast.UnaryOperator, pos models.Location, operand func() (ast.Expression, error)) (ast.Expression, error) {
	expr, err := operand()
	if err != nil {
		return nil, err
	}
	return &ast.UnaryExpression{Operator: op, Expr: expr, Pos: pos}, nil
}

// parseDuckDBLambda parses LAMBDA x, y: body. The body is a full expression.
func (p *Parser) parseDuckDBLambda() (ast.Expression, error) {
	pos := p.currentLocation()
	p.advance() // Consume LAMBDA
	var params []ast.Expression
	for {
		name, err := p.parseDuckDBNameIdent()
		if err != nil {
			return nil, err
		}
		params = append(params, name)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeColon) {
		return nil, p.expectedError(": after the lambda parameters")
	}
	p.advance() // Consume :
	body, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	left := params[0]
	if len(params) > 1 {
		left = &ast.TupleExpression{Expressions: params}
	}
	return &ast.BinaryExpression{Left: left, Operator: "->", Right: body, Lambda: true, Extras: &ast.BinaryExtras{LambdaKeyword: true}, Pos: pos}, nil
}

// parseDuckDBParen parses what follows "(": a subquery, a parenthesized
// expression, or a row: (), (a,), (a, b).
func (p *Parser) parseDuckDBParen() (ast.Expression, error) {
	pos := p.currentLocation()
	if p.isDuckDBParenthesizedQuery() {
		p.advance() // Consume (
		query, err := p.parseSubqueryExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		return &ast.SubqueryExpression{Subquery: query, Pos: pos}, nil
	}
	p.advance() // Consume (
	items, trailing, err := p.parseDuckDBExprList(models.TokenTypeRParen)
	if err != nil {
		return nil, err
	}
	if len(items) == 1 && !trailing {
		return &ast.ParenthesizedExpression{Expr: items[0], Pos: pos}, nil
	}
	return &ast.TupleExpression{Expressions: items}, nil
}

// isDuckDBParenthesizedQuery reports whether the "(" at the current token
// opens a query, possibly through further parentheses that hold the first
// operand of a set operation: (SELECT 1), ((SELECT 1) UNION (SELECT 2)). The
// inner pair of ((SELECT 1)) alone is a subquery in a parenthesized
// expression.
func (p *Parser) isDuckDBParenthesizedQuery() bool {
	if p.isQueryStartAt(1) {
		return true
	}
	if p.peekTypeAt(1) != models.TokenTypeLParen {
		return false
	}
	n := 1
	for p.peekTypeAt(n) == models.TokenTypeLParen {
		n++
	}
	if !p.isQueryStartAt(n) {
		return false
	}
	end := p.skipParenGroupAt(1)
	if end < 0 {
		return false
	}
	switch p.peekTypeAt(end) {
	case models.TokenTypeUnion, models.TokenTypeExcept, models.TokenTypeIntersect,
		models.TokenTypeOrder, models.TokenTypeLimit:
		return true
	}
	return false
}

// parseSubqueryExpression parses the query of a subquery expression, which
// may also start with VALUES or "(".
func (p *Parser) parseSubqueryExpression() (ast.Statement, error) {
	if p.isType(models.TokenTypeLParen) || p.isType(models.TokenTypeValues) {
		return p.parseDerivedTableQuery()
	}
	return p.parseSubquery()
}

// parseDuckDBExprList parses a comma-separated list of expressions up to and
// including the closing token. A trailing comma is allowed and reported.
func (p *Parser) parseDuckDBExprList(end models.TokenType) (items []ast.Expression, trailing bool, err error) {
	for !p.isType(end) {
		item, err := p.parseDuckDBArg()
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
		if trailing = p.isType(models.TokenTypeComma); trailing {
			p.advance() // Consume ,
		} else if !p.isType(end) {
			return nil, false, p.expectedError(", or closing bracket")
		}
	}
	p.advance() // Consume the closing token
	return items, trailing, nil
}

// parseDuckDBArg parses one argument of a method call or an element of a
// row: an expression, a named argument (name := value) or a wildcard with
// modifiers.
func (p *Parser) parseDuckDBArg() (ast.Expression, error) {
	if next := p.peekTypeAt(1); (next == models.TokenTypeAssignment || next == models.TokenTypeRArrow) && p.isWordToken() {
		arg := &ast.NamedArgument{
			Name: p.currentToken.Token.Value, Pos: p.currentLocation(),
			Bare: p.currentToken.Token.Quote == 0, ColonEquals: next == models.TokenTypeAssignment,
		}
		p.advance() // Consume the name
		p.advance() // Consume := or =>
		var err error
		arg.Value, err = p.parseExpression()
		return arg, err
	}
	arg, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if isStarArg(arg) && p.isStarModifierStart() {
		return p.parseStarModifiers(arg)
	}
	return arg, nil
}

// parseDuckDBList parses a list literal or a list comprehension; the current
// token is "[".
func (p *Parser) parseDuckDBList() (ast.Expression, error) {
	pos := p.currentLocation()
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	p.advance() // Consume [
	list := ast.GetArrayConstructor()
	p.noteExprDraw(list)
	list.Bracket = true
	for !p.isType(models.TokenTypeRBracket) {
		item, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if len(list.Elements) == 0 && p.isUnquotedWord("FOR") {
			return p.parseDuckDBComprehension(item, pos)
		}
		list.Elements = append(list.Elements, item)
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRBracket) {
			return nil, p.expectedError(", or ]")
		}
	}
	p.advance() // Consume ]
	return list, nil
}

// parseDuckDBComprehension parses the rest of [element FOR x[, i] IN list
// [IF condition]]; the current token is FOR.
func (p *Parser) parseDuckDBComprehension(element ast.Expression, pos models.Location) (ast.Expression, error) {
	list := &ast.ListComprehension{Element: element, Pos: pos}
	p.advance() // Consume FOR
	for {
		name, err := p.parseDuckDBNameIdent()
		if err != nil {
			return nil, err
		}
		list.Vars = append(list.Vars, name)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeIn) {
		return nil, p.expectedError("IN after the loop variable")
	}
	p.advance() // Consume IN
	var err error
	if list.List, err = p.parseExpression(); err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeIf) || p.isUnquotedWord("IF") {
		p.advance() // Consume IF
		if list.If, err = p.parseExpression(); err != nil {
			return nil, err
		}
	}
	if !p.isType(models.TokenTypeRBracket) {
		return nil, p.expectedError("]")
	}
	p.advance() // Consume ]
	return list, nil
}

// parseDuckDBEntries parses a struct literal {'a': 1, b: 2}, or with isMap
// the entries of MAP {key: value}, whose keys are expressions. The current
// token is "{".
func (p *Parser) parseDuckDBEntries(isMap bool) (ast.Expression, error) {
	obj := &ast.ObjectLiteral{Map: isMap, Pos: p.currentLocation()}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	p.advance() // Consume {
	for !p.isType(models.TokenTypeRBrace) {
		var entry ast.ObjectEntry
		switch {
		case isMap:
			entry.Key, err = p.parseExpression()
		case p.isStringLiteral():
			entry.Key = p.parseStringLiteralExpr()
		default:
			entry.Key, err = p.parseDuckDBNameIdent()
		}
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeColon) {
			return nil, p.expectedError(": after the key")
		}
		p.advance() // Consume :
		if entry.Value, err = p.parseExpression(); err != nil {
			return nil, err
		}
		obj.Entries = append(obj.Entries, entry)
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRBrace) {
			return nil, p.expectedError(", or }")
		}
	}
	p.advance() // Consume }
	return obj, nil
}

// parseDuckDBBareIn parses the operand of "x IN list" written without
// parentheses, which tests whether the list contains x.
func (p *Parser) parseDuckDBBareIn(left ast.Expression, not bool, pos models.Location) (ast.Expression, error) {
	list, err := p.parseDuckDBOperand()
	if err != nil {
		return nil, err
	}
	return &ast.InExpression{Expr: left, List: []ast.Expression{list}, Not: not, Bare: true, Pos: pos}, nil
}

// parseDuckDBStatement parses the statements that DuckDB does not share with
// the other dialects, among them the utility statements whose text is kept as
// written. ok is false when the current token starts none of them.
func (p *Parser) parseDuckDBStatement() (stmt ast.Statement, ok bool, err error) {
	next := p.peekToken().Token
	switch p.currentToken.Token.Type {
	case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeInsert, models.TokenTypeCreate, models.TokenTypeLParen:
		return nil, false, nil
	case models.TokenTypeUpdate:
		// UPDATE EXTENSIONS [(name, ...)]
		if equalsUpper(next.Value, "EXTENSIONS") && next.Quote == 0 {
			switch p.peekTypeAt(2) {
			case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeLParen:
				return p.parseVerbatimStatement("UPDATE EXTENSIONS")
			}
		}
		return nil, false, nil
	}
	if p.currentToken.Token.Quote != 0 {
		return nil, false, nil
	}
	word := strings.ToUpper(p.currentToken.Token.Value)
	bare := next.Type == models.TokenTypeEOF || next.Type == models.TokenTypeSemicolon
	switch word {
	case "DESCRIBE", "DESC", "SUMMARIZE", "SHOW", "COPY", "PRAGMA", "ATTACH", "DETACH", "INSTALL", "LOAD",
		"PREPARE", "EXECUTE", "DEALLOCATE", "COMMENT", "CALL", "RESET", "CONNECT":
		if bare && word != "DESCRIBE" && word != "SHOW" {
			p.advance()
			return nil, true, p.expectedError("arguments after " + word)
		}
		return p.parseVerbatimStatement(word)
	case "ANALYZE", "VACUUM", "CHECKPOINT", "DISCONNECT":
		return p.parseVerbatimStatement(word)
	case "EXPORT", "IMPORT":
		if equalsUpper(next.Value, "DATABASE") {
			return p.parseVerbatimStatement(word)
		}
	case "FORCE":
		if equalsUpper(next.Value, "CHECKPOINT") || equalsUpper(next.Value, "INSTALL") {
			return p.parseVerbatimStatement(word)
		}
	case "EXPLAIN":
		stmt, err = p.parseDuckDBExplain()
		return stmt, true, err
	case "SET":
		return p.parseSetStatement()
	case "USE":
		return p.parseUseStatement()
	case "FROM", "TABLE", "PIVOT", "UNPIVOT", "PIVOT_WIDER", "PIVOT_LONGER":
		if p.isDuckDBQueryWord() {
			stmt, err = p.parseDuckDBQuery()
			return stmt, true, err
		}
	}
	return nil, false, nil
}

// parseDuckDBExplain parses EXPLAIN [ANALYZE] [(option [value], ...)]
// statement. DuckDB has no EXPLAIN table_name.
func (p *Parser) parseDuckDBExplain() (ast.Statement, error) {
	p.advance() // Consume EXPLAIN
	explain := &ast.ExplainStatement{Keyword: "EXPLAIN"}
	var parts []string
	option := func() {
		parts = append(parts, explainTokenText(p.currentToken.Token))
		p.advance()
	}
	if p.isTokenMatch("ANALYZE") {
		option()
	}
	if p.isType(models.TokenTypeLParen) {
		switch word := p.utilityWord(p.currentPos + 1); word {
		case "SELECT", "FROM", "WITH", "VALUES", "TABLE", "PIVOT", "UNPIVOT", "": // a query in parentheses
		default:
			for !p.isType(models.TokenTypeRParen) {
				if p.isType(models.TokenTypeEOF) || p.isType(models.TokenTypeSemicolon) {
					return nil, p.expectedError(")")
				}
				option()
			}
			option()
		}
	}
	explain.Options = joinExplainOptions(parts)
	var err error
	explain.Statement, err = p.parseStatement()
	if err != nil {
		return nil, err
	}
	return explain, nil
}

// isDuckDBName reports whether the current token is an unquoted word that is
// not reserved in DuckDB, so that it can name a table, column or function. The
// tokenizer gives many such words (RANGE, LIST, FIRST) a keyword type.
func (p *Parser) isDuckDBName() bool {
	tok := &p.currentToken.Token
	switch tok.Type {
	case models.TokenTypeExists, models.TokenTypeRow, models.TokenTypeValues, models.TokenTypeGrouping:
		if p.peekTypeAt(1) == models.TokenTypeLParen {
			return false // EXISTS (...), ROW (...): syntax of its own
		}
	}
	return tok.Type != models.TokenTypeIdentifier && !p.isStringLiteral() && tok.Quote == 0 && isBareWord(tok.Value) &&
		!namequote.IsEngineReserved(tok.Value, keywords.DialectDuckDB)
}

// isDuckDBTypeWord reports whether the current token names one of the types
// whose name is a keyword: UNION(...), ROW(...).
func (p *Parser) isDuckDBTypeWord() bool {
	return p.isDuckDBName() ||
		(p.isType(models.TokenTypeUnion) || p.isType(models.TokenTypeRow)) && p.peekTypeAt(1) == models.TokenTypeLParen
}

// isDuckDBAtClause reports whether the current tokens start AT (...).
func (p *Parser) isDuckDBAtClause() bool {
	return p.isUnquotedWord("AT") && p.peekTypeAt(1) == models.TokenTypeLParen
}

// duckDBObjectKind returns the kind of the object that a CREATE or DROP
// statement names when the statement's text is kept as written, or "". The
// current token follows CREATE or DROP.
func (p *Parser) duckDBObjectKind() string {
	for i := 0; ; i++ {
		switch w := p.wordAt(i); w {
		case "OR", "REPLACE", "TEMP", "TEMPORARY", "PERSISTENT", "LOCAL":
		case "MACRO", "FUNCTION", "TYPE", "SECRET", "SEQUENCE", "SCHEMA", "DATABASE", "TRIGGER":
			return w
		default:
			return ""
		}
	}
}

// isDuckDBAlterAction reports whether the current tokens start an ALTER TABLE
// action whose text is kept as written: SET or RESET of table options, SORTED
// BY and PARTITIONED BY, a change of type with USING alone, and any action on
// a field of a struct column (ADD COLUMN s.a INTEGER).
func (p *Parser) isDuckDBAlterAction() bool {
	i := p.currentPos
	switch p.utilityWord(i) {
	case "SET", "RESET":
		return true
	case "ADD", "DROP", "RENAME", "ALTER":
		i++
	default:
		return false
	}
	if p.utilityWord(i) == "COLUMN" {
		i++
	}
	if p.utilityWord(i) == "IF" {
		if i++; p.utilityWord(i) == "NOT" {
			i++
		}
		i++ // EXISTS
	}
	if i+1 >= len(p.tokens) {
		return false
	}
	return p.tokens[i+1].Token.Type == models.TokenTypePeriod ||
		p.utilityWord(i+1) == "TYPE" && p.utilityWord(i+2) == "USING"
}

// parseDuckDBMatchBy parses BY NAME or BY POSITION, which says how INSERT and
// MERGE match the source columns to the target's.
func (p *Parser) parseDuckDBMatchBy() ast.ColumnMatchBy {
	if !p.isType(models.TokenTypeBy) {
		return ast.ColumnMatchDefault
	}
	for _, by := range [...]ast.ColumnMatchBy{ast.ColumnMatchName, ast.ColumnMatchPosition} {
		if p.peekValueIs(1, by.String()) {
			p.advance() // Consume BY
			p.advance() // Consume NAME / POSITION
			return by
		}
	}
	return ast.ColumnMatchDefault
}

// parseDuckDBMergeUsing parses the USING (column, ...) of MERGE, written in
// place of ON.
func (p *Parser) parseDuckDBMergeUsing() ([]*ast.Identifier, error) {
	p.advance() // Consume USING
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after USING")
	}
	var cols []*ast.Identifier
	err := p.parseDuckDBItems(func() error {
		name, err := p.parseDuckDBNameIdent()
		if err == nil {
			cols = append(cols, name)
		}
		return err
	})
	return cols, err
}

// parseDuckDBMergeAction parses the MERGE actions that only DuckDB has:
// UPDATE and INSERT that take every column (UPDATE [BY NAME], UPDATE SET *,
// INSERT [BY NAME] [*]) and ERROR [message]. done is false when the current
// tokens start an ordinary action.
func (p *Parser) parseDuckDBMergeAction(action *ast.MergeAction) (done bool, err error) {
	if p.isTokenMatch("ERROR") {
		action.ActionType = "ERROR"
		p.advance() // Consume ERROR
		if !p.atDuckDBMergeActionEnd() {
			action.DuckDB = &ast.DuckDBMergeAction{}
			action.DuckDB.ErrorMessage, err = p.parseExpression()
		}
		return true, err
	}
	star := func(n int) bool {
		t := p.peekTypeAt(n)
		return t == models.TokenTypeMul || t == models.TokenTypeAsterisk
	}
	switch {
	case p.isType(models.TokenTypeUpdate):
		if p.peekTypeAt(1) == models.TokenTypeSet && !star(2) {
			return false, nil
		}
		action.ActionType = "UPDATE"
	case p.isType(models.TokenTypeInsert):
		switch p.peekTypeAt(1) {
		case models.TokenTypeLParen, models.TokenTypeValues, models.TokenTypeDefault:
			return false, nil
		}
		action.ActionType = "INSERT"
	default:
		return false, nil
	}
	action.DuckDB = &ast.DuckDBMergeAction{AllColumns: true}
	p.advance() // Consume UPDATE / INSERT
	set := p.isType(models.TokenTypeSet)
	if set {
		p.advance() // Consume SET
	} else {
		action.DuckDB.By = p.parseDuckDBMatchBy()
	}
	if star(0) && (set || action.ActionType == "INSERT") {
		p.advance() // Consume *
		action.DuckDB.Star = true
	}
	if !p.atDuckDBMergeActionEnd() {
		return true, p.expectedError("WHEN or end of MERGE action")
	}
	return true, nil
}

func (p *Parser) atDuckDBMergeActionEnd() bool {
	return p.isAnyType(models.TokenTypeWhen, models.TokenTypeSemicolon, models.TokenTypeEOF, models.TokenTypeRParen) ||
		p.isReturningKeyword()
}

// parseDuckDBPivotItems parses the items of a PIVOT or UNPIVOT IN list, up to
// and including its ")". texts holds the source text of each item.
func (p *Parser) parseDuckDBPivotItems() (items []ast.Expression, texts []string, err error) {
	for !p.isType(models.TokenTypeRParen) {
		start := p.currentPos
		item, err := p.parseDuckDBSelectItem()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
		texts = append(texts, p.renderTokenRange(start, p.currentPos))
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRParen) {
			return nil, nil, p.expectedError(", or ) in IN list")
		}
	}
	if len(items) == 0 {
		return nil, nil, p.expectedError("at least one value in IN list")
	}
	p.advance() // Consume )
	return items, texts, nil
}

// parseDuckDBPivotColumns parses the rest of the PIVOT clause of a FROM item
// after its FOR, up to and including its ")":
//
//	column IN (value [AS name], ...) [column IN (...)] ... [GROUP BY column, ...])
func (p *Parser) parseDuckDBPivotColumns(clause *ast.PivotClause) error {
	for {
		start := p.currentPos
		column, err := p.parseAdditiveExpression()
		if err != nil {
			return err
		}
		pc := ast.PivotColumn{Column: column}
		text := p.renderTokenRange(start, p.currentPos)
		if !p.isType(models.TokenTypeIn) {
			return p.expectedError("IN in PIVOT clause")
		}
		p.advance() // Consume IN
		var texts []string
		if p.isType(models.TokenTypeLParen) {
			p.advance() // Consume (
			pc.InValues, texts, err = p.parseDuckDBPivotItems()
		} else {
			pc.InEnum, err = p.parseDuckDBNameIdent()
		}
		if err != nil {
			return err
		}
		if len(clause.Columns) == 0 {
			clause.PivotColumn, clause.InValues = text, texts
		}
		clause.Columns = append(clause.Columns, pc)
		if p.isType(models.TokenTypeGroup) {
			if clause.GroupBy, err = p.parseGroupByClause(&ast.SelectStatement{}); err != nil {
				return err
			}
			if !p.isType(models.TokenTypeRParen) {
				return p.expectedError(") to close PIVOT clause")
			}
		}
		if p.isType(models.TokenTypeRParen) {
			p.advance() // Consume )
			return nil
		}
	}
}

// isDuckDBUntypedColumn reports whether a column definition ends after its
// name, as in CREATE TABLE t (a, b) AS SELECT 1, 2.
func (p *Parser) isDuckDBUntypedColumn() bool {
	return p.duckDB && (p.isType(models.TokenTypeComma) || p.isType(models.TokenTypeRParen))
}

// isDuckDBListEnd reports whether the token after a trailing comma ends the
// assignment list instead of naming the next column.
func (p *Parser) isDuckDBListEnd() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeRParen,
		models.TokenTypeWhere, models.TokenTypeFrom, models.TokenTypeWhen:
		return true
	}
	return p.isUnquotedWord("RETURNING")
}
