// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// This file types statements the parser used to keep only as verbatim
// UtilityStatement text (#1047): Snowflake COPY INTO and CREATE TASK,
// CREATE TRIGGER, SQL Server CREATE / ALTER PROCEDURE and FUNCTION, Oracle
// CREATE MATERIALIZED VIEW LOG and ALTER ... COMPILE.
//
// The verbatim scan stays authoritative: it decides, as before, whether the
// statement is accepted and where it ends. Only then is the same token range
// decoded into a typed node. A range the decoder does not recognise in full
// keeps the verbatim UtilityStatement, so acceptance and statement
// boundaries never change.

// typedVerbatim returns the typed form of the verbatim statement u, which
// spans tokens [start, end), or nil to keep u. The parser is left at end
// either way. A decode that does not complete only keeps u, but a context
// cancellation observed while decoding is returned: the fallbacks inside
// the decoders (a body kept as a verbatim leaf) must not hide it.
func (p *Parser) typedVerbatim(u *ast.UtilityStatement, start, end int) (ast.Statement, error) {
	if p.oracleRoutineAt(u.Kind, start) {
		p.decodePLSQLBody(u, start, end, (*routineParser).oracleRoutine)
		return nil, p.contextErr()
	}
	if p.isMySQLFamily() && mysqlBodyKind(u.Kind) {
		p.decodeRoutineBody(u, start, end, (*routineParser).mysqlRoutine)
		return nil, p.contextErr()
	}
	if (p.IsPostgreSQL() || p.IsRedshift()) && postgresqlBodyKind(u.Kind) {
		p.decodeRoutineBody(u, start, end, (*routineParser).postgresqlRoutine)
		return nil, nil
	}
	if p.viewEnd != 0 && p.IsSQLServer() && p.tsqlCursorBodyAt(u.Kind, start) {
		p.decodeRoutineBody(u, start, end, (*routineParser).tsqlCursorBody)
		return nil, p.contextErr()
	}
	decode := p.typedVerbatimDecoder(u.Kind)
	if decode == nil || end <= start {
		return nil, nil
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, nil
	}
	saved := p.snapshotState()
	view := p.enterTokenView(end)
	p.seek(start)
	stmt, ok := decode()
	ok = ok && stmt != nil && p.currentPos == end
	p.leaveTokenView(&view)
	p.restoreState(saved)
	p.seek(end)
	if cerr := p.contextErr(); cerr != nil || !ok {
		if stmt != nil {
			p.releaseStatements([]ast.Statement{stmt})
		}
		return nil, cerr
	}
	span := ast.StmtSpan{Pos: u.Pos, End: p.tokens[end-1].End}
	switch s := stmt.(type) {
	case *ast.CopyIntoStatement:
		s.StmtSpan = span
	case *ast.CreateRoutineStatement:
		s.StmtSpan, s.Text = span, u.Text
		return s, nil
	case *ast.CreateTriggerStatement:
		s.StmtSpan = span
	case *ast.CreateTaskStatement:
		s.StmtSpan = span
	case *ast.MaterializedViewLogStatement:
		s.StmtSpan = span
	case *ast.AlterCompileStatement:
		s.StmtSpan = span
	}
	ast.SetSourceText(stmt, u.Text)
	return stmt, nil
}

// contextErr returns the parse context's error, or nil without a context.
func (p *Parser) contextErr() error {
	if p.ctx == nil {
		return nil
	}
	return p.ctx.Err()
}

// typedVerbatimDecoder returns the decoder for a verbatim statement kind in
// the current dialect, or nil.
func (p *Parser) typedVerbatimDecoder(kind string) func() (ast.Statement, bool) {
	switch kind {
	case "COPY":
		if p.IsSnowflake() {
			return p.decodeCopyInto
		}
	case "CREATE TASK":
		if p.IsSnowflake() {
			return p.decodeCreateTask
		}
	case "CREATE TRIGGER":
		if p.IsPostgreSQL() || p.IsMySQL() || p.IsMariaDB() || p.IsSQLServer() ||
			p.IsOracle() || p.IsSQLite() {
			return p.decodeCreateTrigger
		}
	case "CREATE PROCEDURE", "CREATE PROC", "CREATE FUNCTION", "ALTER PROC":
		if p.typesTSQLRoutines() {
			return p.decodeCreateRoutine
		}
	case "CREATE MATERIALIZED VIEW LOG":
		if p.IsOracle() {
			return p.decodeCreateMViewLog
		}
	case "ALTER PACKAGE", "ALTER PROCEDURE", "ALTER FUNCTION", "ALTER TRIGGER", "ALTER TYPE":
		if p.IsOracle() {
			return p.decodeAlterCompile
		}
		if (kind == "ALTER PROCEDURE" || kind == "ALTER FUNCTION") && p.typesTSQLRoutines() {
			return p.decodeCreateRoutine
		}
	}
	return nil
}

// ── token helpers ─────────────────────────────────────────────────────────

// atEnd reports whether the parser is at the end of the decoded range (the
// EOF of the limited token view).
func (p *Parser) atEnd() bool { return p.isType(models.TokenTypeEOF) }

// acceptWords consumes the given unquoted words when they come next and
// reports whether they did.
func (p *Parser) acceptWords(words ...string) bool {
	for i, w := range words {
		if p.wordAt(i) != w {
			return false
		}
	}
	for range words {
		p.advance()
	}
	return true
}

// decodeObjectName reads a possibly qualified object name.
func (p *Parser) decodeObjectName() (ast.ObjectName, bool) {
	if p.atEnd() || p.isStringLiteral() {
		return ast.ObjectName{}, false
	}
	from, noted := p.currentPos, p.hasLostDelimiter
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil || name == "" {
		return ast.ObjectName{}, false
	}
	obj := ast.ObjectName{Name: name, Quote: q}
	if p.hasLostDelimiter != noted {
		obj.SetNameDots(p.recoverNameDots(from))
	}
	return obj, true
}

// decodeObjectNames reads a comma-separated list of names.
func (p *Parser) decodeObjectNames() ([]ast.ObjectName, bool) {
	var names []ast.ObjectName
	for {
		n, ok := p.decodeObjectName()
		if !ok {
			return nil, false
		}
		names = append(names, n)
		if !p.isType(models.TokenTypeComma) {
			return names, true
		}
		p.advance()
	}
}

// decodeParenNames reads ( name, ... ).
func (p *Parser) decodeParenNames() ([]ast.ObjectName, bool) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, false
	}
	p.advance()
	names, ok := p.decodeObjectNames()
	if !ok || !p.isType(models.TokenTypeRParen) {
		return nil, false
	}
	p.advance()
	return names, true
}

// decodeIdentifier reads one unqualified column name as an Identifier.
func (p *Parser) decodeIdentifier() (ast.Identifier, bool) {
	pos := p.currentLocation()
	n, ok := p.decodeObjectName()
	if !ok || strings.Contains(n.Name, ".") {
		return ast.Identifier{}, false
	}
	id := ast.Identifier{Name: n.Name, Pos: pos, Quotes: n.Quote}
	id.SetNameDots(n.NameDots())
	if n.Quote.HasStyle() {
		id.QuoteStyle = n.Quote.Style()
		id.Quoted = id.QuoteStyle == '"'
	}
	return id, true
}

// valueRunEnd returns the end of the scalar value starting at the current
// token: the token itself and the tokens written directly after it (-1,
// @stage/path/), stopping at a comma or parenthesis.
func (p *Parser) valueRunEnd() int {
	i := p.currentPos
	if i >= len(p.tokens) {
		return i
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypeLParen, models.TokenTypeRParen:
		return i
	}
	for i+1 < len(p.tokens) && tokensAdjacent(&p.tokens[i], &p.tokens[i+1]) {
		switch p.tokens[i+1].Token.Type {
		case models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypeLParen,
			models.TokenTypeRParen, models.TokenTypeSemicolon:
			return i + 1
		}
		i++
	}
	return i + 1
}

// decodeScalar reads a scalar value (see valueRunEnd) as written.
func (p *Parser) decodeScalar() (string, bool) {
	end := p.valueRunEnd()
	if end <= p.currentPos {
		return "", false
	}
	text := p.renderTokenRange(p.currentPos, end)
	p.seek(end)
	return text, true
}

// isOptionStart reports whether the current tokens are NAME =.
func (p *Parser) isOptionStart() bool {
	if p.wordAt(0) == "" {
		return false
	}
	return p.tokenAt(1).Token.Type == models.TokenTypeEq
}

// decodeOption reads NAME = value, where value is a scalar, a
// parenthesized value list or a parenthesized nested option list.
//
// Each nesting level counts against the parser's recursion limit; an option
// nested past it is not decoded, so the statement keeps its verbatim form.
func (p *Parser) decodeOption() (ast.StatementOption, bool) {
	if !p.isOptionStart() {
		return ast.StatementOption{}, false
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return ast.StatementOption{}, false
	}
	opt := ast.StatementOption{Name: p.wordAt(0), Form: ast.OptionEquals}
	p.advance() // name
	p.advance() // =
	if !p.isType(models.TokenTypeLParen) {
		v, ok := p.decodeScalar()
		opt.Value = v
		return opt, ok
	}
	p.advance() // (
	switch {
	case p.isType(models.TokenTypeRParen):
		opt.Values = []string{}
	case p.isOptionStart():
		opts, comma, ok := p.decodeOptionList()
		if !ok {
			return opt, false
		}
		opt.Options, opt.CommaSeparated = opts, comma
	default:
		opt.Values = []string{}
		for {
			v, ok := p.decodeScalar()
			if !ok {
				return opt, false
			}
			opt.Values = append(opt.Values, v)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
	}
	if !p.isType(models.TokenTypeRParen) {
		return opt, false
	}
	p.advance() // )
	return opt, true
}

// decodeOptionList reads options up to a closing parenthesis, separated by
// spaces or consistently by commas.
func (p *Parser) decodeOptionList() ([]ast.StatementOption, bool, bool) {
	var opts []ast.StatementOption
	commas := 0
	for !p.isType(models.TokenTypeRParen) {
		if len(opts) > 0 && p.isType(models.TokenTypeComma) {
			commas++
			p.advance()
		}
		o, ok := p.decodeOption()
		if !ok {
			return nil, false, false
		}
		opts = append(opts, o)
	}
	if commas != 0 && commas != len(opts)-1 {
		return nil, false, false
	}
	return opts, commas > 0, true
}

// decodeExpression parses an expression.
func (p *Parser) decodeExpression() (ast.Expression, bool) {
	if p.atEnd() {
		return nil, false
	}
	e, err := p.parseExpression()
	if err != nil || e == nil {
		return nil, false
	}
	return e, true
}

// decodeStatementTo parses one statement that must end exactly at token
// index end. The parser state is restored when it does not.
func (p *Parser) decodeStatementTo(end int) (ast.Statement, bool) {
	return p.statementInView(end, false)
}

func (p *Parser) statementInView(end int, boundary bool) (ast.Statement, bool) {
	start := p.currentPos
	if start >= end {
		return nil, false
	}
	saved := p.snapshotState()
	view := p.enterTokenView(end)
	if boundary {
		p.markImplicitEnd(start)
	}
	stmt, err := p.parseStatement()
	ok := err == nil && stmt != nil && p.currentPos == end
	p.leaveTokenView(&view)
	if boundary {
		p.implicitEnd = saved.implicitEnd
	}
	if !ok {
		if stmt != nil {
			p.releaseStatements([]ast.Statement{stmt})
		}
		p.restoreState(saved)
		p.seek(start)
		return nil, false
	}
	p.seek(end)
	return stmt, true
}

// verbatimLeaf returns tokens [start, end) as a verbatim UtilityStatement
// whose kind is its first word, and moves the parser to end.
func (p *Parser) verbatimLeaf(start, end int) *ast.UtilityStatement {
	leaf := &ast.UtilityStatement{
		Kind: p.utilityWord(start),
		Text: p.renderTokenRange(start, end),
		Pos:  p.tokens[start].Start,
	}
	p.seek(end)
	return leaf
}

// matchingParen returns the index of the ")" closing the "(" at index open,
// or -1.
func (p *Parser) matchingParen(open int) int {
	depth := 0
	for i := open; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
			if depth == 0 {
				return i
			}
		case models.TokenTypeEOF:
			return -1
		}
	}
	return -1
}

// viewEndIndex is the index of the EOF that ends the current token view.
func (p *Parser) viewEndIndex() int { return len(p.tokens) - 1 }
