// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// This file types SQL Server CREATE [OR ALTER] / ALTER PROCEDURE and
// FUNCTION. As for the other statements of typed_utility.go, the verbatim
// scan decides whether the statement is accepted and where it ends.

// typesTSQLRoutines reports whether routine definitions are typed: in SQL
// Server, except for the legacy fingerprint, whose stored values must not
// change (see tsqlTypedLeaf).
func (p *Parser) typesTSQLRoutines() bool {
	return p.IsSQLServer() && !(p.legacyShapes && p.names == namesStable)
}

// tsqlRoutine is where the parts of a CREATE / ALTER PROCEDURE, FUNCTION or
// TRIGGER are.
type tsqlRoutine struct {
	kind string // PROCEDURE, PROC, FUNCTION or TRIGGER
	as   int    // index of the AS before the body, or -1 when a function omits it
	body int    // index of the first token of the body
}

// tsqlRoutineAt finds the body of the T-SQL routine definition starting at
// token index start; ok is false when none starts there or it has no body.
func (p *Parser) tsqlRoutineAt(start int) (r tsqlRoutine, ok bool) {
	i := start + 1
	switch p.utilityWord(start) {
	case "CREATE":
		if p.utilityWord(i) == "OR" && p.utilityWord(i+1) == "ALTER" {
			i += 2
		}
	case "ALTER":
	default:
		return r, false
	}
	r.kind = p.utilityWord(i)
	switch r.kind {
	case "PROCEDURE", "PROC", "FUNCTION", "TRIGGER":
	default:
		return r, false
	}
	depth := 0
	for i = p.nameEnd(i + 1); i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
			continue
		case models.TokenTypeRParen:
			depth--
			continue
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return r, false
		}
		if depth != 0 {
			continue
		}
		switch p.utilityWord(i) {
		case "AS":
			// Not the AS of WITH EXECUTE AS OWNER or of @p AS INT.
			if prev := p.utilityWord(i - 1); prev == "EXECUTE" || prev == "EXEC" ||
				p.tokens[i-1].Token.Type == models.TokenTypePlaceholder {
				continue
			}
			r.as, r.body = i, i+1
			return r, true
		case "BEGIN", "RETURN":
			if r.kind == "FUNCTION" {
				r.as, r.body = -1, i
				return r, true
			}
		case "GO":
			if _, end := p.batchSeparatorEnd(i); end {
				return r, false
			}
		}
	}
	return r, false
}

// tsqlOpenRoutineBody reports whether the statement starting at token index
// start defines a T-SQL procedure or trigger whose body is written without an
// enclosing BEGIN ... END. SQL Server reads everything up to the end of the
// batch as the body:
//
//	CREATE PROCEDURE p AS
//	SET NOCOUNT ON;
//	SELECT 1;
//	GO
//
// A body that is a BEGIN ... END block ends with that block, so that a script
// without GO lines still splits after it. The legacy fingerprint keeps the
// boundaries its stored values were made with.
func (p *Parser) tsqlOpenRoutineBody(start int) bool {
	if !p.typesTSQLRoutines() {
		return false
	}
	r, ok := p.tsqlRoutineAt(start)
	if !ok || r.kind == "FUNCTION" {
		return false
	}
	switch p.utilityWord(r.body) {
	case "BEGIN":
		next := p.utilityWord(r.body + 1)
		return next == "TRY" || !p.beginIsBlock(next)
	case "EXTERNAL":
		return false
	}
	return true
}

// semicolonRun returns the index of the last of the adjacent ';' tokens
// starting at index i, and whether the batch ends after them.
func (p *Parser) semicolonRun(i int) (last int, batchEnds bool) {
	for i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeSemicolon {
		i++
	}
	return i, p.tsqlBatchEndAt(i + 1)
}

// decodeCreateRoutine types a SQL Server routine definition the verbatim scan
// accepted (see typedVerbatim).
func (p *Parser) decodeCreateRoutine() (ast.Statement, bool) {
	s := &ast.CreateRoutineStatement{}
	r, ok := p.tsqlRoutineAt(p.currentPos)
	if !ok {
		return s, false
	}
	s.Kind, s.Keyword, s.OmitAs = "PROCEDURE", r.kind, r.as < 0
	function := r.kind == "FUNCTION"
	if function {
		s.Kind = "FUNCTION"
	}
	s.Alter = p.utilityWord(p.currentPos) == "ALTER"
	p.advance()
	s.OrAlter = p.acceptWords("OR", "ALTER")
	p.advance() // PROCEDURE, PROC or FUNCTION
	if s.Name, ok = p.decodeObjectName(); !ok || !p.decodeRoutineParams(s, function) {
		return s, false
	}
	headerEnd := r.as
	if s.OmitAs {
		headerEnd = r.body
	}
	if p.currentPos > headerEnd {
		return s, false
	}
	header := p.currentPos
	inline := function && p.wordAt(0) == "RETURNS" && p.wordAt(1) == "TABLE"
	s.Header = p.renderTokenRange(header, headerEnd)
	p.seek(r.body)
	end := p.viewEndIndex()
	if r.body >= end || p.isType(models.TokenTypeDollarQuotedString) {
		// $$ ... $$ is another dialect's body.
		return s, false
	}
	if p.acceptWords("EXTERNAL", "NAME") {
		s.External = p.renderTokenRange(p.currentPos, end)
		p.seek(end)
		return s, s.External != "" && !s.OmitAs
	}
	if inline && p.decodeInlineReturn(s, end) {
		return s, true
	}
	body, open, err := p.parseTSQLBodyStatements("END", end)
	if err != nil || p.currentPos != end || len(body) == 0 {
		p.releaseStatements(body)
		p.seek(r.body)
		body, open = []ast.Statement{p.verbatimLeaf(r.body, end)}, ast.StatementMarks{}
	}
	// The statement's own terminator ends the last one.
	open.Mark(len(body) - 1)
	s.Body, s.BodyUnterminated = body, open
	return s, true
}

// decodeInlineReturn reads the body of an inline table-valued function whose
// query is written without parentheses: RETURN SELECT ..., where a RETURN
// outside such a function would end before the SELECT. It leaves the parser
// where it was when the body is anything else.
func (p *Parser) decodeInlineReturn(s *ast.CreateRoutineStatement, end int) bool {
	start := p.currentPos
	if w := p.wordAt(1); p.wordAt(0) != "RETURN" || w != "SELECT" && w != "WITH" {
		return false
	}
	pos := p.currentLocation()
	p.advance()
	query, ok := p.decodeStatementTo(end)
	if !ok {
		p.seek(start)
		return false
	}
	s.Body = []ast.Statement{&ast.ReturnStatement{
		StmtSpan: ast.StmtSpan{Pos: pos, End: p.tokens[end-1].End},
		Text:     p.renderTokenRange(start, end), Query: query,
	}}
	s.BodyUnterminated.Mark(0)
	return true
}

// decodeRoutineParams reads the parameter list: always in parentheses for a
// function, with or without them for a procedure.
func (p *Parser) decodeRoutineParams(s *ast.CreateRoutineStatement, function bool) bool {
	parens := p.matchType(models.TokenTypeLParen)
	if function && !parens {
		return false
	}
	if !p.tsqlLeafLocalVariable() {
		return !parens || function && p.matchType(models.TokenTypeRParen)
	}
	s.ParamsParens = parens
	for {
		if !p.tsqlLeafLocalVariable() {
			return false
		}
		param := &ast.RoutineParam{Name: p.currentToken.Token.Value, Pos: p.currentLocation()}
		// Attached at once, so that a failure releases its default too.
		s.Params = append(s.Params, param)
		p.advance()
		if !p.decodeRoutineParam(param) {
			return false
		}
		if !p.matchType(models.TokenTypeComma) {
			return !parens || p.matchType(models.TokenTypeRParen)
		}
	}
}

// decodeRoutineParam reads a parameter after its name: [AS] type [VARYING]
// [NULL | NOT NULL] [= default] [OUT | OUTPUT] [READONLY].
func (p *Parser) decodeRoutineParam(param *ast.RoutineParam) bool {
	from := p.currentPos
	p.acceptWords("AS")
	if !p.acceptWords("CURSOR") {
		start := p.currentPos
		if _, err := p.parseDataType(); err != nil {
			// xml(CONTENT dbo.schemas) is no type parseDataType knows.
			p.seek(start)
			if !p.acceptWords("XML") || !p.isType(models.TokenTypeLParen) {
				return false
			}
			n := p.skipParenGroupAt(0)
			if n < 0 {
				return false
			}
			p.seek(p.currentPos + n)
		}
	}
	param.DataType = p.renderTokenRange(from, p.currentPos)
	param.Varying = p.acceptWords("VARYING")
	if param.NotNull = p.acceptWords("NOT", "NULL"); !param.NotNull {
		param.Null = p.acceptWords("NULL")
	}
	if p.matchType(models.TokenTypeEq) {
		var ok bool
		if param.Default, ok = p.decodeExpression(); !ok {
			return false
		}
	}
	if param.Out = p.acceptWords("OUT"); param.Out || p.acceptWords("OUTPUT") {
		param.Output = true
	}
	param.ReadOnly = p.acceptWords("READONLY")
	return true
}
