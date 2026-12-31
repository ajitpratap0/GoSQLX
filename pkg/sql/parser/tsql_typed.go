// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"errors"
	"math"
	"strings"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseTSQLBlock() (ast.Statement, bool, error) {
	return p.parseTSQLContainer(false)
}

func (p *Parser) parseTSQLTryCatch() (ast.Statement, bool, error) {
	return p.parseTSQLContainer(true)
}

// semicolonBlockCloses reports whether the T-SQL block that BEGIN; opens at
// start has an END.
func (p *Parser) semicolonBlockCloses(start int) bool {
	if int(p.openBlockWork) > openBlockWorkPasses*len(p.tokens) {
		return false
	}
	_, err := p.utilityStatementEnd()
	p.seek(start)
	if err != nil {
		p.openBlockWork = int32(min(int(p.openBlockWork)+len(p.tokens)-start, math.MaxInt32))
	}
	return err == nil
}

func (p *Parser) parseTSQLContainer(tryCatch bool) (ast.Statement, bool, error) {
	start, pos := p.currentPos, p.currentLocation()
	if start+1 < len(p.tokens) && p.tokens[start+1].Token.Type == models.TokenTypeSemicolon {
		// BEGIN; opens a block like BEGIN. Without an END it is kept as a
		// statement of its own, as it was before blocks were typed.
		// openBlockWork bounds the scans of a script with many of those, as in
		// utilityStatementEnd.
		if !p.tsqlNestActive() && !p.semicolonBlockCloses(start) {
			p.advance()
			return &ast.UtilityStatement{Kind: "BEGIN", Text: p.renderTokenRange(start, start+1), Pos: pos}, true, nil
		}
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		if isRecursionDepthError(err) {
			// Past the depth limit the block stays verbatim, as it was
			// before blocks were typed; the scan behind it does not recurse.
			return p.parseVerbatimStatement("BEGIN")
		}
		return nil, true, err
	}
	// The existing block scanner stays authoritative for where the
	// outermost block ends, so top-level statement boundaries do not move.
	// It runs once, here: the blocks nested in it end where the typed parse
	// finds their END, and share the text and matching ENDs found below.
	outermost := !p.tsqlNestActive()
	var legacyEnd int
	var scanErr error
	if outermost {
		legacyEnd, scanErr = p.utilityStatementEnd()
		// The scan moves the parser when it fails; the typed parse (and its
		// errors) start from the BEGIN either way.
		p.seek(start)
		if scanErr == nil {
			p.tsqlNestBegin(start, legacyEnd)
			defer p.tsqlNest.reset()
		}
	}
	saved := p.snapshotState()
	var first, second []ast.Statement
	var firstOpen, secondOpen ast.StatementMarks
	fallback := func() (ast.Statement, bool, error) {
		p.releaseStatements(first)
		p.releaseStatements(second)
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
	first, firstOpen, err = p.parseTSQLBody(term, start)
	if err != nil {
		// The body already released its children.
		if isRecursionDepthError(err) {
			return fallback() // a statement inside is too deeply nested
		}
		return nil, true, err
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
		catchStart := p.currentPos
		p.advance()
		p.advance()
		second, secondOpen, err = p.parseTSQLBody("END CATCH", catchStart)
		if err != nil {
			if isRecursionDepthError(err) {
				return fallback() // releases first
			}
			p.releaseStatements(first)
			return nil, true, err
		}
		p.advance() // END
		if p.utilityWord(p.currentPos) != "CATCH" {
			return fallback()
		}
		p.advance()
	}
	end := p.currentPos
	if outermost {
		if scanErr != nil {
			p.releaseStatements(first)
			p.releaseStatements(second)
			return nil, true, scanErr
		}
		if legacyEnd != end {
			return fallback()
		}
	}
	if end > len(p.tokens) {
		// A nested block left open at the end of input: its END was read
		// past the last token. The verbatim form keeps it as written.
		return fallback()
	}
	p.seek(end)
	span := ast.StmtSpan{Pos: pos, End: p.tokens[end-1].End}
	// The same text the verbatim form kept: for the outermost block, end
	// equals the existing scanner's end, checked above.
	text := p.tsqlText(start, end)
	if tryCatch {
		return &ast.TryCatchStatement{StmtSpan: span, Try: first, Catch: second, TryUnterminated: firstOpen, CatchUnterminated: secondOpen, Text: text}, true, nil
	}
	return &ast.BlockStatement{StmtSpan: span, Body: first, Unterminated: firstOpen, Text: text}, true, nil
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

// isRecursionDepthError reports whether err is the parser's E2007 depth
// limit. Inside a T-SQL block it makes the innermost block that sees it fall
// back to the verbatim form instead of failing the script, so nesting that
// parsed before blocks were typed still parses.
func isRecursionDepthError(err error) bool {
	var structured *sqlerrors.Error
	return errors.As(err, &structured) && structured.Code == sqlerrors.ErrCodeRecursionDepthLimit
}
