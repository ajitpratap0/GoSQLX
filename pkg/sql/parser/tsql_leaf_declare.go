// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// These readers run behind the authoritative statement boundary. Their caller
// owns speculative state and pooled expression cleanup.
func (p *Parser) parseTSQLDeclareLeaf() *ast.DeclareStatement {
	return p.parseTSQLDeclare(false)
}

func (p *Parser) parseTSQLDeclare(allowCursorTableAS bool) *ast.DeclareStatement {
	p.advance()
	if !p.tsqlLeafLocalVariable() {
		s := &ast.DeclareStatement{Cursor: p.tsqlLeafCursor(true)}
		if s.Cursor == nil {
			return nil
		}
		return s
	}
	var vars []*ast.VariableDecl
	for {
		if !p.tsqlLeafLocalVariable() {
			return nil
		}
		v := ast.VariableDecl{Name: p.currentToken.Token.Value, Pos: p.currentLocation()}
		p.advance()
		start := p.currentPos
		kind := p.utilityWord(start)
		as := kind == "AS"
		if as {
			p.advance()
			kind = p.utilityWord(p.currentPos)
		}
		switch kind {
		case "CURSOR":
			if as && !allowCursorTableAS {
				return nil
			}
			v.IsCursor = true
			p.advance()
		case "TABLE":
			if as && !allowCursorTableAS {
				return nil
			}
			p.advance()
			def := p.currentPos
			if as {
				if !p.tsqlTableVariableDefinition() {
					return nil
				}
			} else if !p.tsqlLeafBalancedParens() {
				return nil
			}
			v.TableDef = p.renderTokenRange(def, p.currentPos)
		default:
			if _, err := p.parseDataType(); err != nil {
				return nil
			}
			v.DataType = p.renderTokenRange(start, p.currentPos)
		}
		if p.matchType(models.TokenTypeEq) {
			if v.IsCursor || v.TableDef != "" {
				return nil
			}
			expr, err := p.parseExpression()
			if err != nil {
				return nil
			}
			v.Default = expr
		}
		more := p.matchType(models.TokenTypeComma)
		if !more && len(vars) == 0 {
			// Keep the single variable and its slice in the statement's
			// allocation. None of this storage belongs to the parser.
			b := &struct {
				stmt ast.DeclareStatement
				decl ast.VariableDecl
				vars [1]*ast.VariableDecl
			}{decl: v}
			b.vars[0] = &b.decl
			b.stmt.Vars = b.vars[:]
			return &b.stmt
		}
		// Give each variable in a list its own address. Taking &v here
		// would also move the single-variable temporary to the heap.
		decl := v
		vars = append(vars, &decl)
		if !more {
			return &ast.DeclareStatement{Vars: vars}
		}
	}
}

func (p *Parser) parseTSQLSetLeaf() *ast.SetVariableStatement {
	p.advance()
	if !p.tsqlLeafLocalVariable() {
		return nil
	}
	s := &ast.SetVariableStatement{Variable: p.currentToken.Token.Value}
	p.advance()
	op := p.currentToken.Token.Value
	switch op {
	case "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=":
		p.advance()
	case "+", "-", "*", "/", "%", "%%", "&", "|", "^":
		p.advance()
		if !p.matchType(models.TokenTypeEq) {
			return nil
		}
		op += "="
	default:
		return nil
	}
	s.Operator = op
	if p.utilityWord(p.currentPos) == "CURSOR" {
		if op != "=" {
			return nil
		}
		s.Cursor = p.tsqlLeafCursor(false)
		if s.Cursor == nil {
			return nil
		}
	} else {
		expr, err := p.parseExpression()
		if err != nil {
			return nil
		}
		s.Value = expr
	}
	return s
}

func (p *Parser) tsqlLeafLocalVariable() bool {
	token := p.currentToken.Token
	return token.Type == models.TokenTypePlaceholder && token.Quote == 0 && len(token.Value) > 1 && token.Value[0] == '@' && token.Value[1] != '@'
}

// The column and constraint grammar checks the definition. Like the
// existing table-variable form, VariableDecl only needs the original text.
func (p *Parser) tsqlTableVariableDefinition() bool {
	if !p.isType(models.TokenTypeLParen) {
		return false
	}
	var table ast.CreateTableStatement
	mark := p.exprDrawMark()
	err := p.parseCreateTableElements(&table)
	p.releaseDroppedDraws(mark)
	return err == nil && len(table.Columns) != 0
}

func (p *Parser) tsqlLeafBalancedParens() bool {
	if !p.matchType(models.TokenTypeLParen) {
		return false
	}
	depth := 1
	for !p.isType(models.TokenTypeEOF) {
		switch p.currentToken.Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
		}
		p.advance()
		if depth == 0 {
			return true
		}
	}
	return false
}

func (p *Parser) tsqlLeafCursor(named bool) *ast.CursorDecl {
	c := &ast.CursorDecl{Pos: p.currentLocation()}
	if named {
		start := p.currentPos
		if !p.isIdentifier() {
			return nil
		}
		p.advance()
		c.Name = p.renderTokenRange(start, p.currentPos)
		// ISO options precede CURSOR. Extended options follow it.
		for p.utilityWord(p.currentPos) == "INSENSITIVE" || p.utilityWord(p.currentPos) == "SCROLL" {
			c.Options = append(c.Options, p.utilityWord(p.currentPos))
			p.advance()
		}
	}
	if p.utilityWord(p.currentPos) != "CURSOR" {
		return nil
	}
	p.advance()
	for {
		switch w := p.utilityWord(p.currentPos); w {
		case "LOCAL", "GLOBAL", "FORWARD_ONLY", "SCROLL", "STATIC", "KEYSET", "DYNAMIC", "FAST_FORWARD", "SCROLL_LOCKS", "OPTIMISTIC", "TYPE_WARNING", "READ_ONLY":
			if w == "READ_ONLY" && named {
				c.ReadOnly = true
			}
			c.Options = append(c.Options, w)
			p.advance()
		default:
			goto query
		}
	}
query:
	if p.utilityWord(p.currentPos) != "FOR" {
		return nil
	}
	p.advance()
	// A cursor's trailing FOR clause belongs to the cursor, not the SELECT.
	end := p.currentPos
	depth := 0
	for end < len(p.tokens) && p.tokens[end].Token.Type != models.TokenTypeEOF {
		typ := p.tokens[end].Token.Type
		if typ == models.TokenTypeLParen {
			depth++
		}
		if typ == models.TokenTypeRParen {
			depth--
		}
		if depth == 0 && p.utilityWord(end) == "FOR" && (p.utilityWord(end+1) == "UPDATE" || p.utilityWord(end+1) == "READ" || p.utilityWord(end+1) == "READ_ONLY") {
			break
		}
		end++
	}
	view := p.enterTokenView(end)
	if !p.matchType(models.TokenTypeSelect) {
		p.leaveTokenView(&view)
		return nil
	}
	q, err := p.parseSelectWithSetOperations()
	complete := err == nil && p.currentPos == end
	p.leaveTokenView(&view)
	if !complete {
		return nil
	}
	c.Query = q
	p.seek(end)
	if p.utilityWord(p.currentPos) == "FOR" {
		p.advance()
		switch p.utilityWord(p.currentPos) {
		case "READ_ONLY":
			c.ReadOnly = true
			p.advance()
		case "READ":
			p.advance()
			if p.utilityWord(p.currentPos) != "ONLY" {
				return nil
			}
			p.advance()
			c.ReadOnly = true
		case "UPDATE":
			p.advance()
			c.ForUpdate = true
			if p.utilityWord(p.currentPos) == "OF" {
				p.advance()
				for {
					if !p.isIdentifier() {
						return nil
					}
					start := p.currentPos
					p.advance()
					c.UpdateOf = append(c.UpdateOf, p.renderTokenRange(start, p.currentPos))
					if !p.matchType(models.TokenTypeComma) {
						break
					}
				}
			}
		default:
			return nil
		}
	}
	return c
}
