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
	return p.names != namesStable && namequote.TableAliasNeedsAS(p.currentToken.Token.Value, keywords.SQLDialect(p.dialectTyped)) && !p.currentNameQuote().HasParts()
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

// parseMarkedName reads a qualified name and records the delimiters and
// interior dots for callers that store its parts in a single string.
func (p *Parser) parseMarkedName(quote *ast.NameQuote, dots *ast.NameDots) (string, error) {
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
		return len(s.Rename)+len(s.Apply)+len(s.Replace) > 0
	case p.isUnquotedWord("RENAME"):
		return len(s.Rename) > 0
	case p.isType(models.TokenTypeExcept), p.isType(models.TokenTypeExclude), p.isUnquotedWord("EXCLUDE"):
		return len(s.Rename) > 0 || len(s.Apply)+len(s.Replace) > 0 || s.ExcludeKeyword != ""
	default:
		return s.Ilike != nil || len(s.Rename)+len(s.Apply)+len(s.Replace) > 0 || s.ExcludeKeyword != ""
	}
}

func (p *Parser) nextStarStage(star *ast.StarExpression) (ast.Expression, error) {
	if p.dialectTyped != dialect.ClickHouse {
		return nil, p.expectedError("wildcard modifiers in dialect order")
	}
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
	if !p.dialectAllows(dialect.ClickHouse, dialect.Generic) {
		return p.expectedError("engine name without arguments")
	}
	saved := p.names
	if saved == namesEngine {
		p.names = namesKeepAll
	}
	p.advance() // (
	args, err := p.engineArgumentList()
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
	return p.isUnquotedWord("PARALLEL") && p.peekTypeAt(1) == models.TokenTypeWith
}

// parseParallelWith runs at script level, so a semicolon always ends the
// group and additional branches don't recurse through the statement parser.
func (p *Parser) parseParallelWith(first ast.Statement) (ast.Statement, error) {
	s := &ast.ParallelWithStatement{Statements: []ast.Statement{first}}
	for {
		if !parallelDDL(s.Statements[len(s.Statements)-1]) {
			p.releaseStatements(s.Statements)
			return nil, p.expectedError("DDL statement in PARALLEL WITH")
		}
		if !p.parallelWithAhead() {
			break
		}
		p.advance()
		p.advance()
		if p.atEnd() || p.isType(models.TokenTypeSemicolon) {
			p.releaseStatements(s.Statements)
			return nil, p.expectedError("DDL statement after PARALLEL WITH")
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

// parseStarColumnList reads col or (col, ...) after EXCLUDE / EXCEPT.
// A delimited part can itself contain dots, including in a qualified name.
func (p *Parser) parseStarColumnList(s *ast.StarExpression) error {
	paren := p.matchType(models.TokenTypeLParen)
	for {
		if !p.isIdentifier() && (!paren || !p.isNonReservedKeyword()) {
			return p.expectedError("column name")
		}
		var q ast.NameQuote
		var dots ast.NameDots
		n, err := p.parseMarkedName(&q, &dots)
		if err != nil {
			return err
		}
		if q != 0 || dots != 0 {
			if s.ExcludeMarks == nil {
				s.ExcludeMarks = &ast.StarExcludeMarks{}
			}
			m := s.ExcludeMarks
			m.Quotes = nameQuoteList(m.Quotes, len(s.Exclude), q)
			if dots != 0 {
				for len(m.Dots) < len(s.Exclude) {
					m.Dots = append(m.Dots, 0)
				}
				m.Dots = append(m.Dots, dots)
			}
		}
		s.Exclude = append(s.Exclude, n)
		if !paren {
			return nil
		}
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(")")
	}
	return nil
}

// Limit branches to typed ClickHouse DDL. A statement producing a result
// set must not be absorbed into a DDL group.
func parallelDDL(stmt ast.Statement) bool {
	switch stmt.(type) {
	case *ast.CreateTableStatement, *ast.CreateViewStatement, *ast.CreateMaterializedViewStatement,
		*ast.DropStatement, *ast.TruncateStatement, *ast.AlterStatement:
		return true
	}
	return false
}

// Engine arguments can also be unquoted words that are keywords elsewhere,
// as in Join(ANY, LEFT, k) and Buffer(default, t, ...).
// A word used in an expression still goes through the expression parser.
func (p *Parser) engineArgumentList() ([]ast.Expression, error) {
	if p.isType(models.TokenTypeRParen) {
		return nil, nil
	}
	var args []ast.Expression
	for {
		if (p.peekTypeAt(1) == models.TokenTypeComma || p.peekTypeAt(1) == models.TokenTypeRParen) &&
			p.isWordToken() && !p.isAnyType(models.TokenTypeNull, models.TokenTypeTrue, models.TokenTypeFalse) {
			quote := p.currentIdentQuote()
			id := &ast.Identifier{Name: p.currentToken.Token.Value, Pos: p.currentLocation(), Quoted: quote == '"', QuoteStyle: quote}
			if quote != 0 {
				id.Quotes = p.currentNameQuote()
			}
			args = append(args, id)
			p.advance()
		} else {
			arg, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			args = append(args, arg)
		}
		if !p.matchType(models.TokenTypeComma) {
			return args, nil
		}
	}
}
