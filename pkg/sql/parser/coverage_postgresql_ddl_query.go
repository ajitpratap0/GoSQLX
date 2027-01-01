// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) postgresCTASOptionAhead() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeUsing:
		return true
	case models.TokenTypeWith:
		return p.peekTypeAt(1) == models.TokenTypeLParen
	case models.TokenTypeOn:
		return p.peekTypeAt(1) == models.TokenTypeCommit || p.peekValueIs(1, "COMMIT")
	}
	return p.isWord("TABLESPACE")
}

func (p *Parser) postgresExecuteAsQuery(stmt *ast.CreateTableStatement) error {
	p.advance() // AS
	execute, err := p.parsePostgresPreparedExecute()
	if err != nil {
		return err
	}
	stmt.AsQuery = execute
	p.parseWithData(stmt)
	return nil
}

func (p *Parser) parsePostgresPreparedExecute() (*ast.PreparedExecuteStatement, error) {
	p.advance() // EXECUTE
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("prepared statement name")
	}
	p.markPostgreSQLForm()
	execute := &ast.PreparedExecuteStatement{
		Name: &ast.Ident{Name: p.currentToken.Token.Value, Quote: p.currentNameQuote()},
	}
	p.advance()
	if !p.matchType(models.TokenTypeLParen) {
		return execute, nil
	}
	for {
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		execute.Args = append(execute.Args, value)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after EXECUTE arguments")
	}
	return execute, nil
}

func (p *Parser) postgresMaterializedViewOptions(s *ast.CreateMaterializedViewStatement) error {
	if p.matchType(models.TokenTypeUsing) {
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return p.expectedError("table access method after USING")
		}
		p.markPostgreSQLForm()
		s.AccessMethod = &ast.Ident{Name: p.currentToken.Token.Value, Quote: p.currentNameQuote()}
		p.advance()
	}
	if p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		pos := p.currentLocation()
		p.advance() // WITH
		opts, err := p.parseOptionList()
		if err != nil {
			return err
		}
		p.markPostgreSQLForm()
		s.Options = append(s.Options, ast.TableOption{Name: "WITH", Form: ast.TableOptionList, Sub: opts, Pos: pos})
	}
	return nil
}

// postgresExtendedExplainAhead finds an explainable DDL or EXECUTE subject
// without consuming the options. EXPLAIN of ordinary queries retains its
// existing AST and option handling.
func (p *Parser) postgresExtendedExplainAhead() bool {
	i := 0
	if p.isType(models.TokenTypeLParen) {
		for i = 1; i < maxExplainOptionTokens; i++ {
			t := p.peekTypeAt(i)
			if t == models.TokenTypeRParen {
				i++
				break
			}
			if t == models.TokenTypeSemicolon || t == models.TokenTypeEOF {
				return false
			}
		}
	} else {
		if p.peekValueIs(i, "ANALYZE") || p.peekValueIs(i, "ANALYSE") {
			i++
		}
		if p.peekValueIs(i, "VERBOSE") {
			i++
		}
	}
	return p.peekTypeAt(i) == models.TokenTypeCreate || p.peekValueIs(i, "EXECUTE")
}

func (p *Parser) parsePostgresExtendedExplain() (ast.Statement, error) {
	opts, err := p.parsePostgresExplainOptions()
	if err != nil {
		return nil, err
	}
	var subject ast.Statement
	if p.isWord("EXECUTE") {
		subject, err = p.parsePostgresPreparedExecute()
	} else {
		subject, err = p.parseStatement()
		if err == nil {
			switch s := subject.(type) {
			case *ast.CreateMaterializedViewStatement:
			case *ast.CreateTableStatement:
				if s.AsQuery == nil && !s.AsTableKeyword {
					return nil, p.expectedError("CREATE TABLE AS after EXPLAIN")
				}
			default:
				return nil, p.expectedError("CREATE TABLE AS, CREATE MATERIALIZED VIEW, or EXECUTE after EXPLAIN")
			}
		}
	}
	if err != nil {
		return nil, err
	}
	p.markPostgreSQLForm()
	return &ast.ExplainStatement{Keyword: "EXPLAIN", Statement: subject, StructuredOptions: opts}, nil
}

func (p *Parser) parsePostgresExplainOptions() (*ast.ExplainOptions, error) {
	opts := &ast.ExplainOptions{}
	if !p.matchType(models.TokenTypeLParen) {
		if p.isWord("ANALYZE") || p.isWord("ANALYSE") {
			opts.Items = append(opts.Items, ast.ExplainOption{Name: p.wordAt(0)})
			p.advance()
		}
		if p.isWord("VERBOSE") {
			opts.Items = append(opts.Items, ast.ExplainOption{Name: "VERBOSE"})
			p.advance()
		}
		return opts, nil
	}
	opts.Parenthesized = true
	for {
		name := keywordIn(p.wordAt(0), "ANALYZE", "ANALYSE", "VERBOSE", "COSTS", "SETTINGS", "GENERIC_PLAN", "BUFFERS",
			"SERIALIZE", "WAL", "TIMING", "SUMMARY", "MEMORY", "FORMAT")
		if name == "" {
			return nil, p.expectedError("PostgreSQL EXPLAIN option")
		}
		p.advance()
		opt := ast.ExplainOption{Name: name}
		switch {
		case p.isStringLiteral():
			opt.Value, opt.ValueKind = p.currentToken.Token.Value, ast.TableOptionString
			p.advance()
		case p.isType(models.TokenTypeNumber):
			opt.Value, opt.ValueKind = p.currentToken.Token.Value, ast.TableOptionNumeric
			p.advance()
		case p.isWordToken():
			opt.Value = p.wordAt(0)
			if opt.Value == "" {
				return nil, p.expectedError("EXPLAIN option argument")
			}
			p.advance()
		}
		opts.Items = append(opts.Items, opt)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after EXPLAIN options")
	}
	return opts, nil
}
