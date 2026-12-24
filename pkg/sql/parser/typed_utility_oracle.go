// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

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
	from, noted := p.currentPos, p.hasLostDelimiter
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "table name after ON")
	}
	obj := ast.ObjectName{Name: name, Quote: q}
	if p.hasLostDelimiter != noted {
		obj.SetNameDots(p.recoverNameDots(from))
	}
	return &ast.MaterializedViewLogStatement{
		StmtSpan: ast.StmtSpan{Pos: p.tokens[dropIdx].Start, End: p.tokens[p.currentPos-1].End},
		Drop:     true,
		Table:    obj,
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
