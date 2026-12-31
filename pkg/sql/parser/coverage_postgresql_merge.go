// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// postgresMergeTarget reads a relation expression, including both forms of
// ONLY and the descendant marker after a plain table name.
func (p *Parser) postgresMergeTarget() (*ast.TableReference, error) {
	only := p.isWord("ONLY")
	parenthesized := false
	if only {
		p.markPostgreSQLForm()
		p.advance()
		parenthesized = p.matchType(models.TokenTypeLParen)
	}
	ref, err := p.parseTableReference()
	if err != nil {
		return nil, err
	}
	ref.Only = only
	if parenthesized {
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after MERGE target")
		}
		tableModifiers(ref).Dialect = &ast.DialectTable{OnlyParenthesized: true}
	} else if !only && p.matchType(models.TokenTypeMul) {
		p.markPostgreSQLForm()
		tableModifiers(ref).InheritStar = true
	}
	return ref, nil
}

// postgresMergeSource reads precisely one table reference. A joined
// reference carries its own ON predicates, before the MERGE match condition.
func (p *Parser) postgresMergeSource() (ast.TableReference, error) {
	first, joins, err := p.parseFromItem()
	if err != nil {
		return first, err
	}
	if p.isJoinKeyword() {
		joins, err = p.parseJoinClauses(first, joins)
		if err != nil {
			return first, err
		}
	}
	if len(joins) == 0 {
		return first, nil
	}
	p.markPostgreSQLForm()
	return ast.TableReference{Modifiers: &ast.TableModifiers{Group: &ast.JoinGroup{
		Tables: []ast.TableReference{first}, Joins: joins, Unparenthesized: true,
	}}}, nil
}

func (p *Parser) parseOverridingValue() (ast.OverridingMode, error) {
	p.advance() // OVERRIDING
	var mode ast.OverridingMode
	switch {
	case p.isTokenMatch("SYSTEM"):
		mode = ast.OverrideSystem
	case p.isTokenMatch("USER"):
		mode = ast.OverrideUser
	default:
		return mode, p.expectedError("SYSTEM or USER")
	}
	p.advance()
	if !p.isTokenMatch("VALUE") {
		return mode, p.expectedError("VALUE")
	}
	p.advance()
	return mode, nil
}
