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
// CREATE TRIGGER, Oracle CREATE MATERIALIZED VIEW LOG and ALTER ... COMPILE.
//
// The verbatim scan stays authoritative: it decides, as before, whether the
// statement is accepted and where it ends. Only then is the same token range
// decoded into a typed node. A range the decoder does not recognise in full
// keeps the verbatim UtilityStatement, so acceptance and statement
// boundaries never change.

// typedVerbatim returns the typed form of the verbatim statement u, which
// spans tokens [start, end), or nil to keep u. The parser is left at end
// either way.
func (p *Parser) typedVerbatim(u *ast.UtilityStatement, start, end int) ast.Statement {
	decode := p.typedVerbatimDecoder(u.Kind)
	if decode == nil || end <= start {
		return nil
	}
	if err := p.enterRecursion(); err != nil {
		p.leaveRecursion()
		return nil
	}
	defer p.leaveRecursion()
	saved := p.snapshotState()
	restore := p.limitTokenView(end)
	p.seek(start)
	stmt, ok := decode()
	ok = ok && stmt != nil && p.currentPos == end
	restore()
	p.restoreState(saved)
	p.seek(end)
	if !ok {
		if stmt != nil {
			ast.ReleaseStatements([]ast.Statement{stmt})
		}
		return nil
	}
	span := ast.StmtSpan{Pos: u.Pos, End: p.tokens[end-1].End}
	switch s := stmt.(type) {
	case *ast.CopyIntoStatement:
		s.StmtSpan, s.Text = span, u.Text
	case *ast.CreateTriggerStatement:
		s.StmtSpan, s.Text = span, u.Text
	case *ast.CreateTaskStatement:
		s.StmtSpan, s.Text = span, u.Text
	case *ast.MaterializedViewLogStatement:
		s.StmtSpan, s.Text = span, u.Text
	case *ast.AlterCompileStatement:
		s.StmtSpan, s.Text = span, u.Text
	}
	return stmt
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
	case "CREATE MATERIALIZED VIEW LOG":
		if p.IsOracle() {
			return p.decodeCreateMViewLog
		}
	case "ALTER PACKAGE", "ALTER PROCEDURE", "ALTER FUNCTION", "ALTER TRIGGER", "ALTER TYPE":
		if p.IsOracle() {
			return p.decodeAlterCompile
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
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil || name == "" {
		return ast.ObjectName{}, false
	}
	return ast.ObjectName{Name: name, Quote: q}, true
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
func (p *Parser) decodeOption() (ast.StatementOption, bool) {
	if !p.isOptionStart() {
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
	start := p.currentPos
	if start >= end {
		return nil, false
	}
	saved := p.snapshotState()
	restore := p.limitTokenView(end)
	stmt, err := p.parseStatement()
	ok := err == nil && stmt != nil && p.currentPos == end
	restore()
	if !ok {
		if stmt != nil {
			ast.ReleaseStatements([]ast.Statement{stmt})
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

// ── Oracle materialized view logs and ALTER ... COMPILE ───────────────────

// mviewLogAttributes are the physical attributes of CREATE MATERIALIZED
// VIEW LOG that take a value, and the ones that are flags.
var (
	mviewLogValueAttrs = map[string]bool{
		"TABLESPACE": true, "PCTFREE": true, "PCTUSED": true, "INITRANS": true, "MAXTRANS": true,
	}
	mviewLogFlagAttrs = map[string]bool{
		"LOGGING": true, "NOLOGGING": true, "FILESYSTEM_LIKE_LOGGING": true,
		"CACHE": true, "NOCACHE": true, "NOPARALLEL": true, "PARALLEL": true,
	}
	mviewLogWithItems = map[string]string{
		"PRIMARY": "KEY", "ROWID": "", "SEQUENCE": "", "OBJECT": "ID", "COMMIT": "SCN",
	}
	// mviewLogStorageParams are the parameters of a STORAGE (...) clause of
	// a table, each followed by a value (FREELIST by GROUPS and a value).
	// ENCRYPT and OPTIMAL belong to tablespace and rollback storage: Oracle
	// 23ai rejects them here (ORA-00940, ORA-02143).
	mviewLogStorageParams = map[string]bool{
		"INITIAL": true, "NEXT": true, "MINEXTENTS": true, "MAXEXTENTS": true, "MAXSIZE": true,
		"PCTINCREASE": true, "FREELISTS": true, "FREELIST": true,
		"BUFFER_POOL": true, "FLASH_CACHE": true, "CELL_FLASH_CACHE": true,
	}
)

// decodeStorageClause reads STORAGE (param value ...) as an option whose
// nested Options are the parameters, each written NAME value.
func (p *Parser) decodeStorageClause() (ast.StatementOption, bool) {
	opt := ast.StatementOption{Name: "STORAGE", Form: ast.OptionSpaced, Options: []ast.StatementOption{}}
	if !p.acceptWords("STORAGE") || !p.isType(models.TokenTypeLParen) {
		return opt, false
	}
	p.advance() // (
	for !p.isType(models.TokenTypeRParen) {
		name := p.wordAt(0)
		if !mviewLogStorageParams[name] {
			return opt, false
		}
		p.advance()
		if name == "FREELIST" {
			if !p.acceptWords("GROUPS") {
				return opt, false
			}
			name = "FREELIST GROUPS"
		}
		if mviewLogStorageParams[p.wordAt(0)] {
			return opt, false
		}
		v, ok := p.decodeScalar()
		if !ok {
			return opt, false
		}
		opt.Options = append(opt.Options, ast.StatementOption{Name: name, Form: ast.OptionSpaced, Value: v})
	}
	p.advance() // )
	return opt, len(opt.Options) > 0
}

func (p *Parser) decodeCreateMViewLog() (ast.Statement, bool) {
	s := &ast.MaterializedViewLogStatement{}
	if !p.acceptWords("CREATE", "MATERIALIZED", "VIEW", "LOG", "ON") {
		return s, false
	}
	var ok bool
	if s.Table, ok = p.decodeObjectName(); !ok {
		return s, false
	}
	for {
		w := p.wordAt(0)
		switch {
		case mviewLogValueAttrs[w]:
			p.advance()
			v, ok := p.decodeScalar()
			if !ok {
				return s, false
			}
			s.Attributes = append(s.Attributes, ast.StatementOption{Name: w, Form: ast.OptionSpaced, Value: v})
			continue
		case w == "STORAGE":
			o, ok := p.decodeStorageClause()
			if !ok {
				return s, false
			}
			s.Attributes = append(s.Attributes, o)
			continue
		case mviewLogFlagAttrs[w]:
			p.advance()
			o := ast.StatementOption{Name: w, Form: ast.OptionFlag}
			if w == "PARALLEL" && p.isType(models.TokenTypeNumber) {
				o.Form = ast.OptionSpaced
				o.Value, _ = p.decodeScalar()
			}
			s.Attributes = append(s.Attributes, o)
			continue
		}
		break
	}
	if p.acceptWords("WITH") {
		// A comma-separated list of items, with at most one column list,
		// written as its own item or right after an item: WITH ROWID (a),
		// WITH SEQUENCE (a), PRIMARY KEY and WITH (a), ROWID are accepted
		// by Oracle 23ai; WITH (a) ROWID and two column lists are not.
		colsAt := -1
		for {
			if p.isType(models.TokenTypeLParen) {
				if colsAt >= 0 {
					return s, false
				}
				if s.WithColumns, ok = p.decodeParenNames(); !ok {
					return s, false
				}
				colsAt = len(s.WithItems)
			} else {
				w := p.wordAt(0)
				second, known := mviewLogWithItems[w]
				if !known {
					return s, false
				}
				item := w
				p.advance()
				if second != "" {
					if !p.acceptWords(second) {
						return s, false
					}
					item += " " + second
				}
				s.WithItems = append(s.WithItems, item)
				if p.isType(models.TokenTypeLParen) && colsAt < 0 {
					if s.WithColumns, ok = p.decodeParenNames(); !ok {
						return s, false
					}
					colsAt = len(s.WithItems)
				}
			}
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
		s.With = true
		if colsAt >= 0 {
			s.WithItemsAfterColumns = len(s.WithItems) - colsAt
		}
	}
	for _, nv := range []string{"INCLUDING", "EXCLUDING"} {
		if p.acceptWords(nv, "NEW", "VALUES") {
			s.NewValues = nv
			break
		}
	}
	if p.acceptWords("PURGE") {
		purge := &ast.MaterializedViewLogPurge{}
		s.Purge = purge
		if p.acceptWords("IMMEDIATE") {
			purge.Immediate = true
			for _, m := range []string{"SYNCHRONOUS", "ASYNCHRONOUS"} {
				if p.acceptWords(m) {
					purge.Mode = m
				}
			}
		} else {
			if p.acceptWords("START", "WITH") {
				if purge.StartWith, ok = p.decodeExpression(); !ok {
					return s, false
				}
			}
			if p.acceptWords("NEXT") {
				if purge.Next, ok = p.decodeExpression(); !ok {
					return s, false
				}
			} else if p.acceptWords("REPEAT", "INTERVAL") {
				if purge.RepeatInterval, ok = p.decodeExpression(); !ok {
					return s, false
				}
			}
			if purge.StartWith == nil && purge.Next == nil && purge.RepeatInterval == nil {
				return s, false
			}
		}
	}
	switch {
	case p.acceptWords("FOR", "FAST", "REFRESH"):
		s.ForRefresh = "FAST"
	case p.acceptWords("FOR", "SYNCHRONOUS", "REFRESH", "USING"):
		s.ForRefresh = "SYNCHRONOUS"
		if s.StagingLog, ok = p.decodeObjectName(); !ok {
			return s, false
		}
	}
	return s, true
}

// parseDropMViewLog parses Oracle DROP MATERIALIZED VIEW LOG ON table; the
// parser is after MATERIALIZED VIEW and at LOG.
func (p *Parser) parseDropMViewLog(dropIdx int) (ast.Statement, error) {
	p.advance() // LOG
	p.advance() // ON
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "table name after ON")
	}
	return &ast.MaterializedViewLogStatement{
		StmtSpan: ast.StmtSpan{Pos: p.tokens[dropIdx].Start, End: p.tokens[p.currentPos-1].End},
		Drop:     true,
		Table:    ast.ObjectName{Name: name, Quote: q},
		Text:     p.renderTokenRange(dropIdx, p.currentPos),
	}, nil
}

func (p *Parser) decodeAlterCompile() (ast.Statement, bool) {
	s := &ast.AlterCompileStatement{}
	if !p.acceptWords("ALTER") {
		return s, false
	}
	s.ObjectType = p.wordAt(0)
	p.advance()
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return s, false
	}
	if !p.acceptWords("COMPILE") {
		return s, false
	}
	s.Debug = p.acceptWords("DEBUG")
	switch w := p.wordAt(0); {
	case w == "PACKAGE" && s.ObjectType == "PACKAGE",
		(w == "SPECIFICATION" || w == "BODY") && (s.ObjectType == "PACKAGE" || s.ObjectType == "TYPE"):
		s.Unit = w
		p.advance()
	}
	for p.isOptionStart() {
		o, ok := p.decodeOption()
		if !ok || o.Value == "" {
			return s, false
		}
		s.Parameters = append(s.Parameters, o)
	}
	s.ReuseSettings = p.acceptWords("REUSE", "SETTINGS")
	return s, true
}
