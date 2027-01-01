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
)

// This file holds the DuckDB grammar that no other dialect has: list, struct
// and map literals, keyword lambdas, chained method calls, FROM-first queries,
// PIVOT and UNPIVOT statements and row sampling. The shared parser calls into
// it only when Parser.duckDB is set.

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
// is that of the same query written SELECT list FROM t; FromFirst records the
// order.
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
	} else if name, from, joins, err = p.parseFromClause(nil, true); err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeSelect) {
		p.advance() // Consume SELECT
		return p.parseSelectBody(&fromFirstClause{tableName: name, tables: from, joins: joins})
	}
	stmt := &ast.SelectStatement{Pos: pos, TableName: name, From: from, Joins: joins, FromFirst: true}
	duck := stmt.EnsureDuckDB()
	duck.NoSelect, duck.TableWord = true, table
	stmt.Columns = []ast.Expression{&ast.Identifier{Name: "*", Pos: pos}}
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
		stmt.Unchecked = p.unchecked(stmt.Kind, start, i)
		p.seek(i)
		return stmt, nil
	}
	stmt.Text = p.renderTokenRange(start, len(p.tokens))
	stmt.Unchecked = p.unchecked(stmt.Kind, start, len(p.tokens))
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
		if stmt.Unpivot {
			stmt.On, err = p.parseSelectColumnList()
		} else {
			stmt.On, err = p.parseDuckDBPivotOn()
		}
		if err != nil {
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
		if err := p.parseQueryTail(&stmt.Tail); err != nil {
			return nil, err
		}
	}
	return stmt, nil
}

// parseDuckDBPivotOn parses the ON list of a PIVOT statement. Unlike in a
// select list, the values of "column IN (value AS name, ...)" take names.
func (p *Parser) parseDuckDBPivotOn() ([]ast.Expression, error) {
	var on []ast.Expression
	for {
		var item ast.Expression
		var err error
		if p.isDuckDBPivotValueList() {
			item, err = p.parseDuckDBPivotOnValues()
		} else {
			item, err = p.parseDuckDBSelectItem()
		}
		if err != nil {
			return nil, err
		}
		on = append(on, item)
		if !p.isType(models.TokenTypeComma) {
			return on, nil
		}
		p.advance() // Consume ,
		if p.atDuckDBSelectListEnd() {
			return on, nil // ON a, b, USING ...
		}
	}
}

// parseDuckDBPivotOnValues parses "column IN (value [AS name], ...)".
func (p *Parser) parseDuckDBPivotOnValues() (ast.Expression, error) {
	column, err := p.parseAdditiveExpression()
	if err != nil {
		return nil, err
	}
	in := &ast.InExpression{Expr: column, Pos: p.currentLocation()}
	if !p.isType(models.TokenTypeIn) {
		return nil, p.expectedError("IN after the PIVOT column")
	}
	p.advance() // Consume IN
	p.advance() // Consume (
	if in.List, _, err = p.parseDuckDBPivotItems(); err != nil {
		return nil, err
	}
	return in, nil
}

// isDuckDBPivotValueList recognizes an identifier, call or parenthesized
// expression followed by IN (values). An unparenthesized unary or binary
// expression uses the ordinary IN grammar, which disallows value aliases.
func (p *Parser) isDuckDBPivotValueList() bool {
	n := 0
	if !p.isType(models.TokenTypeLParen) {
		if !p.isIdentifier() && !p.isWordToken() {
			return false
		}
		for n++; p.peekTypeAt(n) == models.TokenTypePeriod; {
			n += 2
		}
	}
	if p.peekTypeAt(n) == models.TokenTypeLParen {
		n = p.skipParenGroupAt(n)
		if n < 0 {
			return false
		}
	}
	return p.peekTypeAt(n) == models.TokenTypeIn && p.peekTypeAt(n+1) == models.TokenTypeLParen &&
		p.peekTypeAt(n+2) != models.TokenTypeRParen && !p.isQueryStartAt(n+2)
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

// atDuckDBListEnd recognizes a trailing comma after a GROUP BY or ORDER BY
// item only at a clause or query boundary. A second comma is never a boundary.
func (p *Parser) atDuckDBListEnd() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeRParen,
		models.TokenTypeHaving, models.TokenTypeOrder, models.TokenTypeLimit,
		models.TokenTypeOffset, models.TokenTypeFetch, models.TokenTypeUnion,
		models.TokenTypeExcept, models.TokenTypeIntersect:
		return true
	}
	return p.isUnquotedWord("QUALIFY") || p.isUnquotedWord("WINDOW") || p.isUsingSample()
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
	var prefix *ast.AliasedExpression
	if p.isAliasPrefix() {
		prefix = &ast.AliasedExpression{Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote(), AliasFirst: true}
		p.advance() // Consume the alias
		p.advance() // Consume :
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
	if prefix != nil {
		prefix.Expr = expr
		return prefix, nil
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
			from := p.currentPos
			name, err := p.parseDuckDBColumnName()
			if err == nil {
				se.AddExclude(name, p.starColumnDots(from, name))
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
			if err != nil {
				return err
			}
			if p.isType(models.TokenTypePeriod) {
				var parts []string
				for p.isType(models.TokenTypePeriod) {
					parts = append(parts, name)
					p.advance() // Consume .
					if !p.isAliasAfterAS() {
						return p.expectedError("column name after .")
					}
					name = p.currentToken.Token.Value
					p.advance()
				}
				for len(se.ReplaceQualifiers) < len(se.Replace) {
					se.ReplaceQualifiers = append(se.ReplaceQualifiers, nil)
				}
				se.ReplaceQualifiers = append(se.ReplaceQualifiers, parts)
			}
			se.Replace = append(se.Replace, &ast.AliasedExpression{Expr: e, Alias: name})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if p.isUnquotedWord("RENAME") && p.isStarModifierStart() {
		p.advance() // Consume RENAME
		err := p.parseDuckDBItems(func() error {
			from := p.currentPos
			column, err := p.parseDuckDBColumnName()
			if err != nil {
				return err
			}
			dots := p.starColumnDots(from, column)
			name, err := p.parseDuckDBAsName()
			if err == nil {
				se.Rename = append(se.Rename, ast.StarRename{Column: column, ColumnDots: dots, Alias: name})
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

func (p *Parser) duckDBJoinAliasStart() bool {
	return p.isType(models.TokenTypeAs) || p.isTableAliasToken() && !p.isJoinKeyword() &&
		!p.isQualifyKeyword() && !p.isWindowClauseKeyword() && !p.isPivotKeyword() && !p.isUnpivotKeyword()
}

// parseDuckDBJoinAlias keeps the alias on the joined relation, including
// when it is the right operand of another join.
func (p *Parser) parseDuckDBJoinAlias(tables []ast.TableReference, joins []ast.JoinClause) (ast.TableReference, error) {
	ref := ast.TableReference{Modifiers: &ast.TableModifiers{Group: &ast.JoinGroup{Tables: tables, Joins: joins}}}
	if p.isType(models.TokenTypeAs) {
		ref.AliasAS = p.aliasKeepsAS()
		p.advance()
	}
	if !p.isTableAliasToken() {
		return ref, p.expectedError("alias after joined table")
	}
	ref.Alias, ref.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	err := p.parseTableColumnAliases(&ref)
	return ref, err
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
