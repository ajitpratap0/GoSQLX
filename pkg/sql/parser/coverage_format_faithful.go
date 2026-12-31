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
