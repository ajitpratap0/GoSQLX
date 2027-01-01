// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// A GoogleSQL loop transfer can refer to an enclosing label. Keep this
// context on the recursive descent stack, separate from ordinary SQL.
type bigQueryBlock struct {
	parent  *bigQueryBlock
	stmt    *ast.ProcedureStatement
	handler bool
}

func (p *Parser) bigQueryCompound(kind string) (ast.Statement, bool, error) {
	s, err := p.bigQueryBlock(kind, nil)
	return s, true, err
}

func (p *Parser) bigQueryBlock(kind string, parent *bigQueryBlock) (ast.Statement, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}

	s := &ast.ProcedureStatement{Kind: kind, BigQuery: true}
	s.Pos = p.currentLocation()
	b := bigQueryBlock{parent: parent, stmt: s}
	if p.peekTypeAt(1) == models.TokenTypeColon {
		s.Label, err = p.bigQueryVariableName()
		if err != nil {
			return nil, err
		}
		for scope := parent; scope != nil; scope = scope.parent {
			if strings.EqualFold(scope.stmt.Label, s.Label) {
				return nil, p.expectedError("a label distinct from enclosing blocks")
			}
		}
		p.advance()
	}
	pos := p.currentLocation()
	p.advance() // opener
	switch kind {
	case "IF", "CASE":
		if err = p.bigQueryBranches(&b, pos); err != nil {
			return nil, err
		}
	default:
		part := ast.ProcedurePart{Word: kind, Pos: pos}
		switch kind {
		case "WHILE":
			if part.Condition, err = p.parseExpression(); err != nil {
				return nil, err
			}
			if !p.takeWords("DO") {
				return nil, p.expectedError("DO")
			}
		case "FOR":
			name, err := p.bigQueryVariableName()
			if err != nil {
				return nil, err
			}
			s.Names = []string{name}
			if !p.takeWords("IN") || !p.matchType(models.TokenTypeLParen) {
				return nil, p.expectedError("IN (query)")
			}
			if s.Query, err = p.parseQueryExpression("SELECT or WITH"); err != nil {
				return nil, err
			}
			if !p.matchType(models.TokenTypeRParen) || !p.takeWords("DO") {
				return nil, p.expectedError(") DO")
			}
		}
		if err = p.bigQueryStatementList(&b, part); err != nil {
			return nil, err
		}
		pos = p.currentLocation()
		switch {
		case kind == "BEGIN" && p.takeWords("EXCEPTION"):
			if !p.takeWords("WHEN", "ERROR", "THEN") {
				return nil, p.expectedError("WHEN ERROR THEN")
			}
			b.handler = true
			if err = p.bigQueryStatementList(&b, ast.ProcedurePart{Word: "EXCEPTION", Pos: pos}); err != nil {
				return nil, err
			}
		case kind == "REPEAT":
			if !p.takeWords("UNTIL") {
				return nil, p.expectedError("UNTIL")
			}
			condition, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			s.Parts = append(s.Parts, ast.ProcedurePart{Word: "UNTIL", Condition: condition, Pos: pos})
		}
	}
	if !p.takeWords("END") || kind != "BEGIN" && !p.takeWords(kind) {
		return nil, p.expectedError("matching END for " + kind)
	}
	if s.Label != "" && !p.atEnd() && !p.isType(models.TokenTypeSemicolon) {
		s.EndLabel, err = p.bigQueryVariableName()
		if err != nil || !strings.EqualFold(s.Label, s.EndLabel) {
			return nil, p.expectedError("matching label " + s.Label)
		}
	}
	s.End = p.tokens[p.currentPos-1].End
	return s, nil
}

func (p *Parser) bigQueryBranches(b *bigQueryBlock, pos models.Location) error {
	s := b.stmt
	word, next := "IF", "ELSEIF"
	if s.Kind == "CASE" {
		if !p.isUnquotedWord("WHEN") {
			e, err := p.parseExpression()
			if err != nil {
				return err
			}
			s.Exprs = []ast.Expression{e}
		}
		word, next = "WHEN", "WHEN"
		pos = p.currentLocation()
		if !p.takeWords(word) {
			return p.expectedError(word)
		}
	}
	for {
		cond, err := p.parseExpression()
		if err != nil {
			return err
		}
		if !p.takeWords("THEN") {
			return p.expectedError("THEN")
		}
		if err = p.bigQueryStatementList(b, ast.ProcedurePart{Word: word, Condition: cond, Pos: pos}); err != nil {
			return err
		}
		word, pos = next, p.currentLocation()
		if !p.takeWords(word) {
			break
		}
	}
	if p.takeWords("ELSE") {
		return p.bigQueryStatementList(b, ast.ProcedurePart{Word: "ELSE", Pos: pos})
	}
	return nil
}

// Each child consumes its own nested delimiters, including CASE expressions
// and subqueries. Only the containing list consumes the trailing semicolon.
func (p *Parser) bigQueryStatementList(b *bigQueryBlock, part ast.ProcedurePart) error {
	for {
		word := p.wordAt(0)
		switch word {
		case "END", "ELSE", "ELSEIF", "WHEN", "UNTIL", "EXCEPTION":
			b.stmt.Parts = append(b.stmt.Parts, part)
			return nil
		}
		if p.atEnd() {
			return p.expectedError("END for " + b.stmt.Kind)
		}
		if word == "DECLARE" && (part.Word != "BEGIN" || !bigQueryCanDeclare(part.Statements)) {
			return p.expectedError("DECLARE at the start of BEGIN")
		}
		child, err := p.bigQueryChild(b, word)
		if err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeSemicolon) {
			return p.expectedError("; after script statement")
		}
		part.Statements = append(part.Statements, child)
	}
}

func bigQueryCanDeclare(stmts []ast.Statement) bool {
	if len(stmts) == 0 {
		return true
	}
	_, ok := stmts[len(stmts)-1].(*ast.DeclareStatement)
	return ok
}

func (p *Parser) bigQueryChild(b *bigQueryBlock, word string) (ast.Statement, error) {
	if p.peekTypeAt(1) == models.TokenTypeColon {
		switch kind := p.wordAt(2); kind {
		case "BEGIN", "WHILE", "LOOP", "REPEAT", "FOR":
			return p.bigQueryBlock(kind, b)
		}
		return nil, p.expectedError("block or loop after label")
	}
	switch word {
	case "BEGIN":
		if p.wordAt(1) != "TRANSACTION" && p.peekTypeAt(1) != models.TokenTypeSemicolon {
			return p.bigQueryBlock(word, b)
		}
	case "IF", "CASE", "WHILE", "LOOP", "REPEAT", "FOR":
		return p.bigQueryBlock(word, b)
	case "SET":
		return p.bigQueryAssignment()
	case "LEAVE", "BREAK", "CONTINUE", "ITERATE", "RAISE", "RETURN", "ASSERT":
		return p.bigQueryControl(b, word)
	}
	if !isBigQueryScriptWord(word) && !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("GoogleSQL script statement")
	}
	p.markImplicitEnd(p.currentPos)
	return p.parseStatement()
}

func (p *Parser) bigQueryAssignment() (ast.Statement, error) {
	s := &ast.SetVariableStatement{Operator: "="}
	s.Pos = p.currentLocation()
	p.advance()
	var err error
	if p.matchType(models.TokenTypeLParen) {
		for {
			name, err := p.bigQueryVariableName()
			if err != nil {
				return nil, err
			}
			s.Variables = append(s.Variables, name)
			if p.matchType(models.TokenTypeRParen) {
				break
			}
			if !p.matchType(models.TokenTypeComma) {
				return nil, p.expectedError("comma or )")
			}
		}
	} else if p.isSystemVariable() {
		s.Variable = p.parseSystemVariable().TokenLiteral()
	} else if s.Variable, err = p.bigQueryVariableName(); err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeEq) {
		return nil, p.expectedError("= in SET")
	}
	if s.Value, err = p.parseExpression(); err != nil {
		return nil, err
	}
	s.End = p.tokens[p.currentPos-1].End
	return s, nil
}

func (p *Parser) bigQueryControl(b *bigQueryBlock, word string) (ast.Statement, error) {
	span := ast.StmtSpan{Pos: p.currentLocation(), End: p.currentToken.End}
	p.advance()
	switch word {
	case "RETURN":
		return &ast.ReturnStatement{StmtSpan: span}, nil
	case "RAISE", "ASSERT":
		s := &ast.ProcedureStatement{StmtSpan: span, Kind: word, BigQuery: true}
		if word == "RAISE" && !p.takeWords("USING", "MESSAGE") {
			for scope := b; scope != nil; scope = scope.parent {
				if scope.handler {
					return s, nil
				}
			}
			return nil, p.expectedError("USING MESSAGE outside exception handler")
		}
		if word == "RAISE" && !p.matchType(models.TokenTypeEq) {
			return nil, p.expectedError("= after MESSAGE")
		}
		e, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		s.Exprs = []ast.Expression{e}
		if word == "ASSERT" && p.takeWords("AS") {
			description, err := p.bigQueryScriptString("assertion description")
			if err != nil {
				return nil, err
			}
			s.Exprs = append(s.Exprs, description)
		}
		s.End = p.tokens[p.currentPos-1].End
		return s, nil
	}
	var label string
	if !p.isType(models.TokenTypeSemicolon) {
		var err error
		label, err = p.bigQueryVariableName()
		if err != nil {
			return nil, err
		}
		span.End = p.tokens[p.currentPos-1].End
	}
	exit := word == "BREAK" || word == "LEAVE"
	for scope := b; scope != nil; scope = scope.parent {
		if label != "" && !strings.EqualFold(scope.stmt.Label, label) {
			continue
		}
		switch scope.stmt.Kind {
		case "BEGIN":
			if label == "" || !exit {
				continue
			}
		case "LOOP", "WHILE", "REPEAT", "FOR":
		default:
			continue
		}
		if exit {
			return &ast.BreakStatement{StmtSpan: span, Keyword: word, Label: label}, nil
		}
		return &ast.ContinueStatement{StmtSpan: span, Keyword: word, Label: label}, nil
	}
	return nil, p.expectedError("enclosing loop or valid label for " + word)
}

func (p *Parser) bigQueryErrorScope(name string) bool {
	return p.dialectTyped.SupportsGoogleSQLScripting() && strings.EqualFold(name, "error")
}
