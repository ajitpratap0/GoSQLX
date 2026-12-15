// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ── Snowflake COPY INTO ───────────────────────────────────────────────────

// isStageLocation reports whether the current token starts a stage or
// external location: @stage, @%table, @~ or a quoted URL.
func (p *Parser) isStageLocation() bool {
	t := p.currentToken.Token
	switch t.Type {
	case models.TokenTypeAtSign:
		return true
	case models.TokenTypePlaceholder:
		return strings.HasPrefix(t.Value, "@")
	}
	return p.isStringLiteral()
}

func (p *Parser) decodeCopyInto() (ast.Statement, bool) {
	s := &ast.CopyIntoStatement{}
	if !p.acceptWords("COPY", "INTO") {
		return s, false
	}
	var ok bool
	if p.isStageLocation() {
		if s.IntoLocation, ok = p.decodeScalar(); !ok {
			return s, false
		}
	} else {
		if s.Into, ok = p.decodeObjectName(); !ok {
			return s, false
		}
		if p.isType(models.TokenTypeLParen) {
			if s.Columns, ok = p.decodeParenNames(); !ok {
				return s, false
			}
		}
	}
	if !p.isType(models.TokenTypeFrom) {
		return s, false
	}
	p.advance()
	switch {
	case p.isType(models.TokenTypeLParen):
		closeAt := p.matchingParen(p.currentPos)
		if closeAt < 0 {
			return s, false
		}
		p.advance()
		if s.FromQuery, ok = p.decodeStatementTo(closeAt); !ok {
			return s, false
		}
		p.advance() // )
	case p.isStageLocation():
		if s.FromLocation, ok = p.decodeScalar(); !ok {
			return s, false
		}
	default:
		if s.From, ok = p.decodeObjectName(); !ok {
			return s, false
		}
	}
	// A load reads from a location or query; an unload writes to one.
	if s.IntoLocation == "" && s.FromLocation == "" && s.FromQuery == nil {
		return s, false
	}
	for !p.atEnd() {
		if p.acceptWords("PARTITION", "BY") {
			e, ok := p.decodeExpression()
			if !ok {
				return s, false
			}
			s.Options = append(s.Options, ast.StatementOption{Name: "PARTITION BY", Form: ast.OptionSpaced, Expr: e})
			continue
		}
		o, ok := p.decodeOption()
		if !ok {
			return s, false
		}
		s.Options = append(s.Options, o)
	}
	return s, true
}

// ── Snowflake CREATE TASK ─────────────────────────────────────────────────

func (p *Parser) decodeCreateTask() (ast.Statement, bool) {
	s := &ast.CreateTaskStatement{}
	if !p.acceptWords("CREATE") {
		return s, false
	}
	s.OrReplace = p.acceptWords("OR", "REPLACE")
	if !p.acceptWords("TASK") {
		return s, false
	}
	s.IfNotExists = p.acceptWords("IF", "NOT", "EXISTS")
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return s, false
	}
	for p.isOptionStart() {
		o, ok := p.decodeOption()
		if !ok {
			return s, false
		}
		s.Options = append(s.Options, o)
	}
	if p.acceptWords("AFTER") {
		if s.After, ok = p.decodeObjectNames(); !ok {
			return s, false
		}
	}
	if p.acceptWords("WHEN") {
		if s.When, ok = p.decodeExpression(); !ok {
			return s, false
		}
	}
	if !p.isType(models.TokenTypeAs) {
		return s, false
	}
	p.advance()
	end := p.viewEndIndex()
	if p.currentPos >= end {
		return s, false
	}
	if body, ok := p.decodeStatementTo(end); ok {
		s.Body = body
	} else {
		s.Body = p.verbatimLeaf(p.currentPos, end)
	}
	return s, true
}
