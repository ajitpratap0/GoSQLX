// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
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
