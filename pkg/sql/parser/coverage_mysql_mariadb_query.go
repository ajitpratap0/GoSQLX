// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseMySQLMariaDBTableTerm() (*ast.TableQuery, error) {
	p.advance() // TABLE
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseTableNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "table name after TABLE")
	}
	table := ast.ObjectName{Name: name, Quote: quote}
	if p.hasLostDelimiter != noted {
		table.SetNameDots(p.recoverNameDots(from))
	}
	return &ast.TableQuery{Table: table}, nil
}

func (p *Parser) parseMySQLMariaDBTableQuery(standalone bool) (ast.Statement, error) {
	term, err := p.parseMySQLMariaDBTableTerm()
	if err != nil {
		return nil, err
	}
	if p.dialectTyped == dialect.MariaDB {
		term.Standalone = true
		return term, p.attachMySQLMariaDBQueryTail(term)
	}
	stmt, err := p.parseSetOperationChain(term, false)
	if stmt == term {
		term.Standalone = standalone
	}
	return stmt, err
}

// mysqlMariaDBTableFileTailAhead keeps the generic TABLE statement fallback
// from accepting a file destination in dialects without that form.
func (p *Parser) mysqlMariaDBTableFileTailAhead() bool {
	for i := p.currentPos + 1; i+1 < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		case models.TokenTypeInto:
			word := p.wordAt(i + 1 - p.currentPos)
			if word == "OUTFILE" || word == "DUMPFILE" {
				return true
			}
		}
	}
	return false
}

func (p *Parser) mysqlMariaDBFileIntoStart() bool {
	return p.isType(models.TokenTypeInto) && !p.dmlReturning && p.peekToken().Token.Quote == 0 &&
		(p.peekValueIs(1, "OUTFILE") || p.peekValueIs(1, "DUMPFILE"))
}

func (p *Parser) mysqlMariaDBQueryTailStart() bool {
	return p.isQueryTailStart() || p.mysqlMariaDBFileIntoStart()
}

func (p *Parser) mysqlMariaDBNeedsParenthesizedTail(stmt ast.Statement) bool {
	if !p.mysqlMariaDBQueryTailStart() {
		return false
	}
	switch q := stmt.(type) {
	case *ast.TableQuery, *ast.ParenthesizedQuery:
		return true
	case *ast.Values:
		return q.Tail != nil || p.mysqlMariaDBFileIntoStart()
	case *ast.SelectStatement:
		return p.dialectTyped == dialect.MySQL && q.HasClausesAfterWindow()
	case *ast.SetOperation:
		if q.Tail != nil {
			return true
		}
		last := lastSetOperation(q)
		if r, ok := last.Right.(*ast.SelectStatement); ok && !last.RightParenthesized && p.dialectTyped == dialect.MySQL {
			return r.HasClausesAfterWindow()
		}
	}
	return false
}

func (p *Parser) parseMySQLMariaDBParenthesizedTail(body ast.Statement) (ast.Statement, error) {
	q := &ast.ParenthesizedQuery{Body: body}
	tail, err := p.parseMySQLMariaDBQueryTail()
	if err != nil {
		return nil, err
	}
	q.Tail = tail
	return q, nil
}

func (p *Parser) parseMySQLMariaDBQueryTail() (*ast.QueryTail, error) {
	var holder ast.SetOperation
	if err := p.parseQueryTail(&holder); err != nil {
		return nil, err
	}
	if p.mysqlMariaDBFileIntoStart() {
		var err error
		if holder.Tail.Into, err = p.parseSelectInto(true); err != nil {
			return nil, err
		}
	}
	return holder.Tail, nil
}

func (p *Parser) attachMySQLMariaDBQueryTail(stmt ast.Statement) error {
	var dst **ast.QueryTail
	switch q := stmt.(type) {
	case *ast.TableQuery:
		dst = &q.Tail
	case *ast.Values:
		if p.dialectTyped == dialect.MySQL && q.RowConstructor {
			dst = &q.Tail
		}
	case *ast.SetOperation:
		switch lastSetOperation(q).Right.(type) {
		case *ast.TableQuery:
			dst = &q.Tail
		case *ast.Values:
			if p.dialectTyped == dialect.MySQL {
				dst = &q.Tail
			}
		}
		if q.Tail != nil && p.mysqlMariaDBFileIntoStart() {
			dst = &q.Tail
		}
	}
	if dst == nil || !p.mysqlMariaDBQueryTailStart() {
		return nil
	}
	if *dst == nil {
		tail, err := p.parseMySQLMariaDBQueryTail()
		*dst = tail
		return err
	}
	if (*dst).Into == nil && p.mysqlMariaDBFileIntoStart() {
		var err error
		(*dst).Into, err = p.parseSelectInto(true)
		return err
	}
	return nil
}
