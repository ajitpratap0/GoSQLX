// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// These spellings bind like PostgreSQL's "any other operator". Check the
// dialect here too: callers can supply tokens made for another dialect.
func (p *Parser) vendorSymbolOperator(v string) (string, int, int) {
	pg := p.dialectTyped == dialect.PostgreSQL || p.dialectTyped == dialect.Unknown
	switch v {
	case "~~", "~~*", "!~~", "!~~*", "<<=", ">>=":
		if pg || p.duckDB() {
			return v, 2, 1
		}
	case "~~~":
		if p.duckDB() {
			return v, 2, 1
		}
	case "@?", "?-", "?-|", "?||", "?#":
		if pg {
			return v, 2, 1
		}
	}
	return "", 0, 0
}

// Do not reinterpret an unsupported binary operator as a match followed
// by a unary complement. Two unary complements remain valid (SELECT ~~x).
func (p *Parser) splitTildes() bool {
	return p.peekTypeAt(1) == models.TokenTypeTilde && p.nextAdjacent(1) && !p.pgOperators()
}

func (p *Parser) questionIsJSON() bool {
	return !p.IsClickHouse() && (p.pgOperators() || p.peekTypeAt(1) != models.TokenTypeMinus || !p.nextAdjacent(1))
}

// The two SQL writers see the decision in TableReference.AliasAS. Preserve
// AS before contextual words even if the tokenizer classified them as names.
func (p *Parser) tableAliasKeepsAS() bool {
	if p.aliasKeepsAS() {
		return true
	}
	return p.names != namesStable && namequote.TableAliasNeedsAS(p.currentToken.Token.Value, keywords.SQLDialect(p.dialectTyped))
}

// A missing SQL Server catalog or schema has no delimiters. Record the
// SQL Server style even when no other part required quotes (srv...t).
func (p *Parser) omittedNamePart(q ast.NameQuote) ast.NameQuote {
	if p.dialectTyped == dialect.SQLServer && p.names != namesStable {
		q = q.WithStyle('[')
	}
	if q != 0 {
		return p.appendBarePart(q)
	}
	return 0
}

// SHOW and DESCRIBE store the name separately from its delimiter marks.
func (p *Parser) parseUtilityName(quote *ast.NameQuote, dots *ast.NameDots) (string, error) {
	from, noted := p.currentPos, p.hasLostDelimiter
	name, q, err := p.parseQualifiedNameOpts(false, false, false)
	*quote = q
	if err == nil && p.hasLostDelimiter != noted {
		*dots = p.recoverNameDots(from)
	}
	return name, err
}

// Preserve the distinction between f()(x) and f(x).
func clickHouseParameters(args []ast.Expression) []ast.Expression {
	if args == nil {
		return []ast.Expression{}
	}
	return args
}

// A StarExpression represents LIKE, EXCEPT, REPLACE and then APPLY, in
// that order. Start a new one whenever combining stages would reorder
// them or merge two lists (possibly with different STRICT modifiers).
func (p *Parser) newStarStage(s *ast.StarExpression) bool {
	switch {
	case p.isUnquotedWord("APPLY"):
		return len(s.Apply) >= 64 // ApplyBare marks 64 items per node.
	case p.isType(models.TokenTypeReplace) || p.isUnquotedWord("REPLACE"):
		return len(s.Apply)+len(s.Replace) > 0
	case p.isType(models.TokenTypeExcept):
		return len(s.Apply)+len(s.Replace) > 0 || s.ExcludeKeyword != ""
	default:
		return s.Ilike != nil || len(s.Apply)+len(s.Replace) > 0 || s.ExcludeKeyword != ""
	}
}

func (p *Parser) nextStarStage(star *ast.StarExpression) (ast.Expression, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	return p.parseStarModifiers(star)
}

// ClickHouse engine arguments are expressions, including equality for
// named collection overrides. Parse them once and render the same trees.
func (p *Parser) parseEngineArguments(opt *ast.TableOption) error {
	if !p.dialectAllows(dialect.ClickHouse) {
		return p.expectedError("engine name without arguments")
	}
	saved := p.names
	if saved == namesEngine {
		p.names = namesKeepAll
	}
	p.advance() // (
	args, err := p.parseMemberArgs(false)
	p.names = saved
	if err != nil {
		return err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after engine arguments")
	}
	opt.ValueKind, opt.ValueArgs = ast.TableOptionCall, args
	return nil
}

func (p *Parser) parallelWithAhead() bool {
	return p.isUnquotedWord("PARALLEL") && p.peekTypeAt(1) == models.TokenTypeWith && p.Capabilities().SupportsParallelWith
}

// parseParallelWith runs at script level, so a semicolon always ends the
// group and additional branches don't recurse through the statement parser.
func (p *Parser) parseParallelWith(first ast.Statement) (ast.Statement, error) {
	s := &ast.ParallelWithStatement{Statements: []ast.Statement{first}}
	for p.parallelWithAhead() {
		if _, ok := s.Statements[len(s.Statements)-1].(*ast.CreateTableStatement); !ok {
			p.releaseStatements(s.Statements)
			return nil, p.expectedError("CREATE TABLE before PARALLEL WITH")
		}
		p.advance()
		p.advance()
		if !p.isType(models.TokenTypeCreate) || p.peekTypeAt(1) != models.TokenTypeTable {
			p.releaseStatements(s.Statements)
			return nil, p.expectedError("CREATE TABLE after PARALLEL WITH")
		}
		next, err := p.parseStatement()
		if err != nil {
			p.releaseStatements(s.Statements)
			return nil, err
		}
		s.Statements = append(s.Statements, next)
	}
	return s, nil
}
