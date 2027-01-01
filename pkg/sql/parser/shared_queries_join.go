// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Keep the whole joined table in scope under the alias, including when
// it is the first FROM item. An alias on its first table has another scope.
func (p *Parser) aliasedJoin(tables []ast.TableReference, joins []ast.JoinClause) (ast.TableReference, error) {
	var ref ast.TableReference
	if !p.dialectTyped.JoinAlias() || len(joins) == 0 || len(tables) != 1 {
		return ref, goerrors.UnsupportedFeatureError("alias after a parenthesized join group", p.currentLocation(), "")
	}
	ref.Modifiers = &ast.TableModifiers{Group: &ast.JoinGroup{Tables: tables, Joins: joins}}
	p.marks |= markSourceForms
	ref.AliasAS = p.isType(models.TokenTypeAs)
	if ref.AliasAS {
		p.advance()
	}
	if !p.isTableAliasToken() {
		return ref, p.expectedError("alias after joined table")
	}
	ref.Alias, ref.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	if p.dialectTyped == dialect.SQLite {
		return ref, nil
	}
	err := p.parseTableColumnAliases(&ref)
	return ref, err
}

// A second JOIN before the required ON starts a right subtree. Its own
// conditions are consumed first. Emit explicit parentheses to keep that
// association even on targets that require them.
func (p *Parser) nestedJoin(right *ast.TableReference) error {
	if !p.dialectTyped.NestedJoinConditions() || !p.isJoinKeyword() {
		return nil
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return err
	}
	joins, err := p.parseJoinClauses(*right, nil)
	if err != nil {
		return err
	}
	group := &ast.JoinGroup{Tables: []ast.TableReference{*right}, Joins: joins}
	*right = ast.TableReference{Modifiers: &ast.TableModifiers{Group: group}}
	return nil
}

// A list element after a comma has no join slice of its own. Use the
// same grouped representation as a joined table on the right of JOIN.
func (p *Parser) commaTable() (ast.TableReference, error) {
	if p.dialectTyped.JoinAlias() && p.isParenthesizedJoinStart() {
		ref, err := p.parseJoinGroup()
		if err != nil {
			return ref, err
		}
		if g := ast.TableRefJoinGroup(&ref); g != nil && len(g.Tables) > 1 && ref.Alias == "" {
			return ref, p.expectedError("alias after a list of tables in parentheses")
		}
		return ref, nil
	}
	return p.parseFromTableReference()
}

// ODBC permits the inner operand of an outer join to be another escape.
func (p *Parser) nestedOuterJoin() (ast.TableReference, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return ast.TableReference{}, err
	}
	ref, _, err := p.mysqlOJ()
	return ref, err
}
