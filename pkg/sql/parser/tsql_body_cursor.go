// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// tsqlCursorBodyAt selects leaves that keep their verbatim representation.
// The typed cursor and declaration nodes cannot render every source spelling.
func (p *Parser) tsqlCursorBodyAt(kind string, start int) bool {
	switch kind {
	case "OPEN", "FETCH", "CLOSE", "DEALLOCATE":
		return true
	case "DECLARE":
		if p.utilityWord(start+2) == "AS" {
			switch p.utilityWord(start + 3) {
			case "TABLE", "CURSOR":
				return true
			}
		}
	}
	return false
}

func (r *routineParser) tsqlCursorBody(b *ast.RoutineBody) bool {
	kind := r.wordAt(0)
	span := ast.StmtSpan{Pos: r.currentLocation(), End: r.tokens[r.viewEndIndex()-1].End}
	b.Language = "T-SQL"
	if kind == "DECLARE" {
		decl := r.parseTSQLDeclare(true)
		if decl == nil {
			return false
		}
		decl.StmtSpan = span
		b.Statements = []ast.Statement{decl}
		return true
	}
	s := &ast.CursorOpStatement{StmtSpan: span, Op: kind}
	b.Statements = []ast.Statement{s}
	r.advance()
	if kind == "FETCH" && !r.tsqlFetchDirection(s) {
		return false
	}
	s.Global = r.acceptWords("GLOBAL")
	if !r.isIdentifier() && (s.Global || !r.tsqlLeafLocalVariable()) {
		return false
	}
	start := r.currentPos
	r.advance()
	s.Cursor = r.renderTokenRange(start, r.currentPos)
	if kind == "FETCH" && r.acceptWords("INTO") {
		for {
			if !r.tsqlLeafLocalVariable() {
				return false
			}
			s.Into = append(s.Into, r.currentToken.Token.Value)
			r.advance()
			if !r.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	return true
}

func (r *routineParser) tsqlFetchDirection(s *ast.CursorOpStatement) bool {
	switch word := r.wordAt(0); word {
	case "NEXT", "PRIOR", "FIRST", "LAST":
		s.FetchDir = word
		r.advance()
	case "ABSOLUTE", "RELATIVE":
		s.FetchDir = word
		r.advance()
		var ok bool
		if s.Offset, ok = r.tsqlFetchOffset(); !ok {
			return false
		}
	default:
		r.acceptWords("FROM")
		return true
	}
	return r.acceptWords("FROM")
}

func (r *routineParser) tsqlFetchOffset() (ast.Expression, bool) {
	start := r.currentPos
	width := 1
	if !r.tsqlLeafLocalVariable() {
		if r.isType(models.TokenTypePlus) || r.isType(models.TokenTypeMinus) {
			width++
		}
		num := r.tokenAt(width - 1).Token
		if num.Type != models.TokenTypeNumber {
			return nil, false
		}
		if _, err := strconv.ParseInt(num.Value, 10, 64); err != nil {
			return nil, false
		}
	}
	offset, err := r.parsePrimaryExpression()
	return offset, err == nil && r.currentPos == start+width
}
