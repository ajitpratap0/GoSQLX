// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"errors"
	"strings"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseTSQLBlock() (ast.Statement, bool, error) {
	return p.parseTSQLContainer(false)
}

func (p *Parser) parseTSQLTryCatch() (ast.Statement, bool, error) {
	return p.parseTSQLContainer(true)
}

func (p *Parser) parseTSQLContainer(tryCatch bool) (ast.Statement, bool, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, true, err
	}
	start, pos := p.currentPos, p.currentLocation()
	saved := p.snapshotState()
	var first, second []ast.Statement
	fallback := func() (ast.Statement, bool, error) {
		ast.ReleaseStatements(first)
		ast.ReleaseStatements(second)
		p.restoreState(saved)
		p.seek(start)
		return p.parseVerbatimStatement("BEGIN")
	}
	p.advance() // BEGIN
	term := "END"
	if tryCatch {
		p.advance() // TRY
		term = "END TRY"
	}
	first, err = p.parseTSQLBody(term)
	if err != nil {
		return nil, true, err // the body already released its children
	}
	p.advance() // END
	if tryCatch {
		if p.utilityWord(p.currentPos) != "TRY" {
			return fallback()
		}
		p.advance()
		if p.utilityWord(p.currentPos) != "BEGIN" || p.utilityWord(p.currentPos+1) != "CATCH" {
			return fallback()
		}
		p.advance()
		p.advance()
		second, err = p.parseTSQLBody("END CATCH")
		if err != nil {
			ast.ReleaseStatements(first)
			return nil, true, err
		}
		p.advance() // END
		if p.utilityWord(p.currentPos) != "CATCH" {
			return fallback()
		}
		p.advance()
	}
	end := p.currentPos
	// The legacy scanner remains authoritative for the container's envelope.
	// BEGIN; END is explicitly supported here, although the legacy scanner
	// treated BEGIN; as a standalone statement rather than a block opener.
	semicolonBlock := false
	for i := start; i < end; i++ {
		if p.tsqlSemicolonBlockAt(i) {
			semicolonBlock = true
			break
		}
	}
	if !semicolonBlock {
		typedState := p.snapshotState()
		p.restoreState(saved)
		p.seek(start)
		legacyEnd, scanErr := p.utilityStatementEnd()
		if scanErr != nil {
			ast.ReleaseStatements(first)
			ast.ReleaseStatements(second)
			return nil, true, scanErr
		}
		if legacyEnd != end {
			return fallback()
		}
		p.restoreState(typedState)
		p.seek(end)
	} else if p.tsqlStatementEnd(start, false) != end {
		return fallback()
	}
	span := ast.StmtSpan{Pos: pos, End: p.tokens[end-1].End}
	if tryCatch {
		return &ast.TryCatchStatement{StmtSpan: span, Try: first, Catch: second}, true, nil
	}
	return &ast.BlockStatement{StmtSpan: span, Body: first}, true, nil
}

// tsqlHardError reports whether err must escape block fallback: resource
// limits, lexical errors, errors that are not structured syntax errors, and
// an unbalanced block (a missing or unmatched END). Other syntax errors in a
// block's statement, including a malformed CASE ... END, fall back.
func (p *Parser) tsqlHardError(err error) bool {
	if err == nil {
		return false
	}
	if p.tsqlUnbalanced != nil && errors.Is(err, p.tsqlUnbalanced) {
		return true
	}
	var structured *sqlerrors.Error
	if !errors.As(err, &structured) {
		return true
	}
	return structured.Code == sqlerrors.ErrCodeRecursionDepthLimit ||
		strings.HasPrefix(string(structured.Code), "E1")
}
