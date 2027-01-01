// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

var postgresEmptyProjectionFollowers = newTokenTypeSet(
	models.TokenTypeFrom, models.TokenTypeInto, models.TokenTypeWhere, models.TokenTypeGroup,
	models.TokenTypeHaving, models.TokenTypeOrder, models.TokenTypeLimit, models.TokenTypeOffset,
	models.TokenTypeFetch, models.TokenTypeFor, models.TokenTypeWith,
	models.TokenTypeUnion, models.TokenTypeExcept, models.TokenTypeIntersect,
	models.TokenTypeRParen, models.TokenTypeEOF, models.TokenTypeSemicolon,
)

// postgresEmptyProjection is used only before reading the first SELECT
// target. DISTINCT requires a target list, and a comma cannot start one.
func (p *Parser) postgresEmptyProjection(distinct bool) bool {
	if distinct || !postgresEmptyProjectionFollowers.has(p.currentToken.Token.Type) && !p.isWindowClauseKeyword() {
		return false
	}
	p.markPostgreSQLForm()
	return true
}

// parsePostgresEmptySelect reads the rest of a SELECT without a target list
// (see postgresEmptyProjection).
func (p *Parser) parsePostgresEmptySelect(pos models.Location, fromFirst *fromFirstClause) (ast.Statement, error) {
	all := p.currentPos > 0 && p.tokens[p.currentPos-1].Token.Type == models.TokenTypeAll
	stmt, fromBuf := newSelectStatement(nil, p.isType(models.TokenTypeFrom) || p.isType(models.TokenTypeInto))
	stmt.Pos = pos
	var err error
	if p.isType(models.TokenTypeInto) {
		into, intoErr := p.parseSelectInto(false)
		if intoErr != nil {
			return nil, intoErr
		}
		stmt.EnsureExtras().Into = into
	}
	switch {
	case fromFirst != nil && p.isType(models.TokenTypeFrom):
		return nil, p.expectedError("one FROM clause")
	case fromFirst != nil:
		stmt.TableName, stmt.From, stmt.Joins, stmt.FromFirst = fromFirst.tableName, fromFirst.tables, fromFirst.joins, true
	case !p.atSelectEnd():
		if stmt.TableName, stmt.From, stmt.Joins, err = p.parseFromClause(fromBuf, false); err != nil {
			return nil, err
		}
	}
	if all {
		stmt.EnsureExtras().DistinctWord = ast.SelectAllRows
	}
	return p.parseSelectRest(stmt)
}

func (p *Parser) postgresWithValues(with *ast.WithClause) (ast.Statement, error) {
	v, err := p.parseValuesQuery()
	if err != nil {
		return nil, err
	}
	p.markPostgreSQLForm()
	v.With = with
	stmt, err := p.parseSetOperationChain(v, false)
	if err != nil {
		return nil, err
	}
	return stmt, p.attachValuesTail(v, stmt)
}

// postgresJoinGroupAlias retains a joined table as one reference so that
// its alias names the complete group and hides the aliases inside it.
func (p *Parser) postgresJoinGroupAlias(tables []ast.TableReference, joins []ast.JoinClause) (ast.TableReference, error) {
	ref := ast.TableReference{Modifiers: &ast.TableModifiers{Group: &ast.JoinGroup{Tables: tables, Joins: joins}}}
	if len(joins) == 0 || len(tables) != 1 {
		return ref, p.expectedError("joined table before alias")
	}
	ref.AliasAS = p.matchType(models.TokenTypeAs)
	if !p.isTableAliasToken() || p.isJoinKeyword() || p.isWindowClauseKeyword() {
		return ref, p.expectedError("alias after joined table")
	}
	p.markPostgreSQLForm()
	ref.Alias, ref.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	err := p.parseTableColumnAliases(&ref)
	return ref, err
}

func (p *Parser) postgresJoinGroupAliasAhead() bool {
	return p.isType(models.TokenTypeAs) ||
		p.isTableAliasToken() && !p.isJoinKeyword() && !p.isWindowClauseKeyword() && !p.isDMLReturningKeyword()
}

func (p *Parser) postgresAnonymousRecordAhead(ref *ast.TableReference) bool {
	return p.peekTypeAt(1) == models.TokenTypeLParen && postgresFunctionReference(ref)
}

func postgresFunctionReference(ref *ast.TableReference) bool {
	return ref.TableFunc != nil || ref.Modifiers != nil && len(ref.Modifiers.RowsFrom) > 0
}

// postgresRecordColumns reads the definitions after a record-returning
// function's optional alias. Every entry has a type, including user-defined
// or qualified types. Column collations belong to the definitions.
func (p *Parser) postgresRecordColumns() (*ast.ColumnAliasList, error) {
	p.advance() // (
	list := &ast.ColumnAliasList{}
	for {
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("column name in record definition")
		}
		list.Quotes = nameQuoteList(list.Quotes, len(list.Names), p.currentNameQuote())
		list.Names = append(list.Names, p.currentToken.Token.Value)
		p.advance()
		typ, err := p.parseDataType()
		if err != nil {
			return nil, err
		}
		list.Types = append(list.Types, typ)
		if p.isType(models.TokenTypeCollate) {
			collation, err := p.parseCollateSuffix(nil)
			if err != nil {
				return nil, err
			}
			for len(list.Collations) < len(list.Names)-1 {
				list.Collations = append(list.Collations, nil)
			}
			list.Collations = append(list.Collations, collation.(*ast.CollateExpression))
		}
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after record definition")
	}
	p.markPostgreSQLForm()
	return list, nil
}

func (p *Parser) postgresAnonymousRecord(ref *ast.TableReference) error {
	p.advance() // AS
	var err error
	ref.ColumnAliases, err = p.postgresRecordColumns()
	if ref.ColumnAliases != nil {
		ref.ColumnAliases.AnonymousRecord = true
	}
	return err
}

func (p *Parser) postgresTypedAliasAhead(ref *ast.TableReference) bool {
	switch p.peekTypeAt(2) {
	case models.TokenTypeComma, models.TokenTypeRParen:
		return false
	}
	return postgresFunctionReference(ref)
}
