// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseTSQLExecLeaf reads one EXEC in the caller's bounded token view.
// The caller checks exact consumption and restores speculative state.
func (p *Parser) parseTSQLExecLeaf() *ast.ExecStatement {
	s := &ast.ExecStatement{Keyword: strings.ToUpper(p.currentToken.Token.Value)}
	p.advance()
	if p.tsqlLeafLocalVariable() && p.peekToken().Token.Type == models.TokenTypeEq {
		s.ReturnVar = p.currentToken.Token.Value
		p.advance()
		p.advance()
	}
	if p.isType(models.TokenTypeLParen) {
		p.advance()
		expr, err := p.parseExpression()
		if err != nil {
			return nil
		}
		s.Dynamic = []ast.Expression{expr}
		if p.isType(models.TokenTypeComma) {
			p.advance()
			var ok bool
			s.DynamicArgs, ok = p.parseTSQLExecArgs()
			if !ok {
				return nil
			}
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil
		}
		p.advance()
	} else if p.wordAt(0) != "AS" || s.ReturnVar != "" {
		if p.tsqlLeafLocalVariable() {
			s.ModuleVar = p.currentToken.Token.Value
			p.advance()
		} else {
			var ok bool
			s.Module, ok = p.decodeObjectName()
			if !ok {
				return nil
			}
		}
		var ok bool
		s.Args, ok = p.parseTSQLExecArgs()
		if !ok {
			return nil
		}
	}
	if p.acceptWords("AS") {
		if p.wordAt(0) != "USER" && p.wordAt(0) != "LOGIN" {
			return nil
		}
		s.As = p.wordAt(0)
		p.advance()
		if !p.isType(models.TokenTypeEq) {
			return nil
		}
		p.advance()
		if !p.isStringLiteral() {
			return nil
		}
		s.AsName = p.currentToken.Token.Value
		p.advance()
	}
	if p.acceptWords("AT") {
		source := p.acceptWords("DATA_SOURCE")
		start := p.currentPos
		if _, ok := p.decodeObjectName(); !ok {
			return nil
		}
		name := p.renderTokenRange(start, p.currentPos)
		if source {
			s.AtSource = name
		} else {
			s.AtServer = name
		}
	}
	if p.wordAt(0) == "WITH" {
		start := p.currentPos
		for !p.atEnd() {
			p.advance()
		}
		s.Options = p.renderTokenRange(start, p.currentPos)
	}
	return s
}

func (p *Parser) parseTSQLExecArgs() ([]*ast.ExecArg, bool) {
	var args []*ast.ExecArg
	for !p.atEnd() && !p.isType(models.TokenTypeRParen) && p.wordAt(0) != "WITH" && p.wordAt(0) != "AT" && p.wordAt(0) != "AS" {
		arg, err := p.parseExecArg()
		if err != nil {
			return nil, false
		}
		args = append(args, arg)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
		if p.atEnd() || p.isType(models.TokenTypeRParen) {
			return nil, false
		}
	}
	return args, true
}
