// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseCoverageIdentifierInvocation reads the argument list after the
// IDENTIFIER(...) that supplies the function name.
func (p *Parser) parseCoverageIdentifierInvocation(name *ast.FunctionCall) (*ast.FunctionCall, error) {
	if !equalsUpper(name.Name, "IDENTIFIER") || name.NameQuote != 0 {
		return name, nil
	}
	if len(name.Arguments) != 1 || name.Distinct || len(name.OrderBy) != 0 || name.Extras != nil && !name.Extras.NamedObjectBinding {
		return nil, p.expectedError("one string or variable in IDENTIFIER")
	}
	lit, ok := name.Arguments[0].(*ast.LiteralValue)
	if !ok || lit.Type != "string" && lit.Type != "placeholder" {
		return nil, p.expectedError("string or variable in IDENTIFIER")
	}
	call, err := p.parseFunctionCall("")
	if err != nil {
		return nil, err
	}
	call.Name, call.Pos, call.Parameters = name.Name, name.Pos, name.Arguments
	call.EnsureExtras().DynamicIdentifier = true
	return call, nil
}

func (p *Parser) parseCoverageNamedBinding(name string) (*ast.FunctionCall, error) {
	pos := p.currentLocation()
	if !p.nextAdjacent(1) || p.peekTypeAt(1) != models.TokenTypeIdentifier {
		return nil, p.expectedError("variable name after colon")
	}
	p.advance() // :
	if p.isQuotedIdentifierToken() {
		return nil, p.expectedError("bind variable name")
	}
	arg := ast.NewPlaceholder(":"+p.currentToken.Token.Value, pos)
	p.advance() // name
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after bind variable")
	}
	return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{arg}, Extras: &ast.FunctionExtras{NamedObjectBinding: true}}, nil
}

func (p *Parser) parseCoverageTableBinding(ref *ast.TableReference) error {
	p.advance() // (
	call, err := p.parseCoverageNamedBinding(ref.Name)
	if err != nil {
		return err
	}
	ref.TableFunc = call
	return nil
}

func (p *Parser) parseCoverageModelReceiver(id *ast.Identifier) (ast.Expression, error) {
	model := ast.ObjectName{Name: id.Name, Quote: id.Quotes}
	if id.Table != "" {
		model.Name = id.Table + "." + id.Name
	}
	if id.Table == "" {
		q, d := p.wholeFunctionNameQuote(id.Quotes, id.Name, id.Pos)
		model.Quote = q
		model.SetNameDots(d)
	} else {
		model.SetNameDots(id.NameDots())
	}
	if id.Name == "*" {
		return nil, p.expectedError("model name before !")
	}
	return p.parseCoverageModelMethod(model)
}

func (p *Parser) parseCoverageCallMethod(s *ast.CallStatement) (*ast.CallStatement, error) {
	model := ast.ObjectName{Name: s.Name, Quote: s.NameQuote}
	model.SetNameDots(s.NameDots())
	call, err := p.parseCoverageModelMethod(model)
	if err != nil {
		return nil, err
	}
	s.ModelMethod = call
	s.Name, s.NameQuote = "", 0
	s.SetNameDots(0)
	return s, nil
}

func (p *Parser) parseCoverageModelMethod(model ast.ObjectName) (*ast.ModelMethodCall, error) {
	p.advance() // !
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("model method name")
	}
	name, quote, pos := p.currentToken.Token.Value, p.currentNameQuote(), p.currentLocation()
	p.advance()
	method, err := p.parseFunctionCall(name)
	if err != nil {
		return nil, err
	}
	method.NameQuote, method.Pos = quote, pos
	return &ast.ModelMethodCall{Model: model, Method: method}, nil
}

func (p *Parser) parseCoverageObjectWildcard(obj *ast.ObjectLiteral, star ast.Expression) (ast.Expression, error) {
	obj.Wildcard = star
	if p.IsSnowflake() && p.acceptWords("ILIKE") {
		if !p.isStringLiteral() {
			return nil, p.expectedError("pattern string after ILIKE")
		}
		obj.Wildcard = &ast.StarExpression{Star: star, Ilike: p.parseStringLiteralExpr()}
	} else if p.isUnquotedWord("EXCLUDE") {
		var err error
		obj.Wildcard, err = p.parseCoverageObjectExclusion(star)
		if err != nil {
			return nil, err
		}
	}
	if !p.matchType(models.TokenTypeRBrace) {
		return nil, p.expectedError("} after wildcard")
	}
	return obj, nil
}

func (p *Parser) parseCoverageObjectExclusion(star ast.Expression) (ast.Expression, error) {
	id, ok := star.(*ast.Identifier)
	if !ok || id.Table == "" {
		return p.parseStarModifiers(star)
	}
	p.advance() // EXCLUDE
	e := &ast.ObjectWildcardExclusion{Star: id, Parenthesized: p.isType(models.TokenTypeLParen)}
	if e.Parenthesized {
		var err error
		e.Columns, e.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
		return e, err
	}
	if !p.isIdentifier() {
		return nil, p.expectedError("column name after EXCLUDE")
	}
	e.Columns = []string{p.currentToken.Token.Value}
	if q := p.currentNameQuote(); q != 0 {
		e.ColumnQuotes = []ast.NameQuote{q}
	}
	p.advance()
	return e, nil
}

func (p *Parser) coverageQualifiedObjectStar(key ast.Expression) bool {
	if !p.IsSnowflake() || p.isType(models.TokenTypeColon) {
		return false
	}
	id, ok := key.(*ast.Identifier)
	return ok && id.Table != "" && id.Name == "*" && !id.Quoted
}
