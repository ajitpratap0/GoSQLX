// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// tsqlTypedLeaf enriches only a range already accepted by the verbatim
// statement reader. Like tsqlTypedCondition, it cannot change the boundary,
// parser state or syntax errors. A cancelled parse must still stop.
func (p *Parser) tsqlTypedLeaf(kind, text string, start, end int) (ast.Statement, error) {
	switch kind {
	case "DECLARE", "SET", "PRINT", "RETURN", "THROW", "RAISERROR", "WAITFOR", "EXEC", "EXECUTE",
		"BREAK", "CONTINUE":
	default:
		return nil, nil
	}
	if end <= start || end > len(p.tokens) {
		return nil, nil
	}
	// Legacy fingerprints walk and rewrite the old tree. Exposing new
	// expression children there would change the stored fingerprint.
	if p.legacyShapes && p.names == namesStable {
		return nil, nil
	}
	if kind == "BREAK" || kind == "CONTINUE" {
		// The word is the whole statement; anything after it stays verbatim.
		if end != start+1 {
			return nil, nil
		}
		span := ast.StmtSpan{Pos: p.tokens[start].Start, End: p.tokens[start].End}
		if kind == "BREAK" {
			return &ast.BreakStatement{StmtSpan: span, Text: text}, nil
		}
		return &ast.ContinueStatement{StmtSpan: span, Text: text}, nil
	}
	saved, cursor := p.snapshotState(), p.currentPos
	names := p.names
	p.names = namesTSQLLeaf
	unbalanced, work := p.tsqlUnbalanced, p.openBlockWork
	// A dotted name that cannot retain its delimiters must not make
	// the formatter reject the original, verbatim statement.
	lost, noted := p.lostDelimiter, p.hasLostDelimiter
	p.hasLostDelimiter = false
	view := p.enterTokenView(end)
	p.seek(start)
	mark := p.exprDrawMark()
	span := ast.StmtSpan{Pos: p.currentLocation(), End: p.tokens[end-1].End}
	var stmt ast.Statement
	if p.enterRecursion() == nil {
		stmt = p.decodeTSQLLeaf(kind, text, span)
	}
	p.leaveRecursion()
	complete := stmt != nil && p.currentPos == end && !p.hasLostDelimiter
	p.lostDelimiter, p.hasLostDelimiter = lost, noted
	p.names = names
	p.leaveTokenView(&view)
	p.restoreState(saved)
	p.tsqlUnbalanced, p.openBlockWork = unbalanced, work
	p.seek(cursor)
	if complete {
		writer, ok := stmt.(interface{ SQL() string })
		if complete = ok; ok {
			// text is the source of the range, so equal text needs no check.
			sql := writer.SQL()
			complete = sql == text || p.tsqlLeafSpelling(start, end, sql)
		}
	}
	if err := p.contextErr(); err != nil || !complete {
		p.releaseDroppedDraws(mark)
		return nil, err
	}
	return stmt, nil
}

// The expression and SELECT renderers can normalize identifiers, remove
// delimiters or introduce an alias. Only keep a leaf whose SQL tokenizes
// back to the original tokens. No containing body is rendered or reparsed.
func (p *Parser) tsqlLeafSpelling(start, end int, sql string) bool {
	tk := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tk)
	tk.SetDialect(keywords.DialectSQLServer)
	var tokens []models.TokenWithSpan
	var err error
	if p.ctx == nil {
		tokens, err = tokscratch.String(tk, sql)
	} else {
		tokens, err = tokscratch.StringContext(p.ctx, tk, sql)
	}
	if err != nil {
		return false
	}
	// Apply the same compound expansion and keyword normalization as parse
	// entry, without using the active parser's tokenBuf.
	var scratch Parser
	ready, inPlace := scratch.prepareLent(tokens)
	if inPlace {
		defer clear(ready[len(tokens):])
	}
	if len(ready) != end-start+1 {
		return false
	}
	for i, t := range p.tokens[start:end] {
		a, b := t.Token, ready[i].Token
		if a.Type != b.Type || a.Quote != b.Quote {
			return false
		}
		if a.Value == b.Value {
			continue
		}
		if a.Quote != 0 || !strings.EqualFold(a.Value, b.Value) {
			return false
		}
		if i == 0 || a.Type.IsKeyword() {
			continue
		}
		// Contextual keywords lexed as identifiers by SQL Server.
		switch b.Value {
		case "CURSOR", "INSENSITIVE", "SCROLL", "LOCAL", "GLOBAL", "FORWARD_ONLY", "STATIC",
			"KEYSET", "DYNAMIC", "FAST_FORWARD", "READ_ONLY", "SCROLL_LOCKS", "OPTIMISTIC", "TYPE_WARNING",
			"READ", "ONLY", "TIME", "DELAY", "LOG", "NOWAIT", "SETERROR", "OUTPUT", "USER", "LOGIN", "AT", "DATA_SOURCE":
		default:
			return false
		}
	}
	return true
}

func (p *Parser) decodeTSQLLeaf(kind, text string, span ast.StmtSpan) ast.Statement {
	switch kind {
	case "DECLARE":
		if s := p.parseTSQLDeclareLeaf(); s != nil {
			s.StmtSpan, s.Text = span, text
			return s
		}
		return nil
	case "SET":
		if s := p.parseTSQLSetLeaf(); s != nil {
			s.StmtSpan, s.Text = span, text
			return s
		}
		return nil
	case "EXEC", "EXECUTE":
		if s := p.parseTSQLExecLeaf(); s != nil {
			s.StmtSpan, s.Text = span, text
			return s
		}
		return nil
	}
	p.advance()
	switch kind {
	case "RETURN":
		if p.atEnd() {
			return &ast.ReturnStatement{StmtSpan: span, Text: text}
		}
	case "THROW":
		if p.atEnd() {
			return &ast.ThrowStatement{StmtSpan: span, Text: text}
		}
	case "WAITFOR":
		w := p.wordAt(0)
		if w != "DELAY" && w != "TIME" {
			return nil
		}
		p.advance()
		value, err := p.parseExpression()
		if err != nil {
			return nil
		}
		return &ast.WaitForStatement{StmtSpan: span, Text: text, Kind: w, Value: value}
	case "RAISERROR":
		if !p.matchType(models.TokenTypeLParen) {
			return nil
		}
	}
	first, err := p.parseExpression()
	if err != nil {
		return nil
	}
	switch kind {
	case "PRINT":
		return &ast.PrintStatement{StmtSpan: span, Text: text, Message: first}
	case "RETURN":
		return &ast.ReturnStatement{StmtSpan: span, Text: text, Value: first}
	}
	// THROW and RAISERROR both require three operands.
	if !p.matchType(models.TokenTypeComma) {
		return nil
	}
	second, err := p.parseExpression()
	if err != nil || !p.matchType(models.TokenTypeComma) {
		return nil
	}
	state, err := p.parseExpression()
	if err != nil {
		return nil
	}
	if kind == "THROW" {
		return &ast.ThrowStatement{StmtSpan: span, Text: text, Number: first, Message: second, State: state}
	}
	r := &ast.RaiserrorStatement{StmtSpan: span, Text: text, Message: first, Severity: second, State: state}
	for p.matchType(models.TokenTypeComma) {
		arg, err := p.parseExpression()
		if err != nil {
			return nil
		}
		r.Args = append(r.Args, arg)
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil
	}
	if p.acceptWords("WITH") {
		for {
			switch option := p.wordAt(0); option {
			case "LOG", "NOWAIT", "SETERROR":
				r.Options = append(r.Options, option)
			default:
				return nil
			}
			p.advance()
			if !p.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	return r
}
