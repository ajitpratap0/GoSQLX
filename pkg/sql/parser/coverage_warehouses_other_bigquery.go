// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// BigQuery's bitwise precedence is |, ^, &, then shifts.
func (p *Parser) warehouseShiftPrecedence(defaultPrec int) int {
	if p.dialectTyped == dialect.BigQuery {
		return 4
	}
	return defaultPrec
}

// bigQueryAggregateLimit identifies the aggregate signatures which take
// an argument-local LIMIT. In particular, it is not a normal call argument.
func (p *Parser) bigQueryAggregateLimit(name string) bool {
	return p.dialectTyped == dialect.BigQuery &&
		(equalsUpper(name, "ARRAY_AGG") || equalsUpper(name, "ARRAY_CONCAT_AGG") || equalsUpper(name, "STRING_AGG"))
}

func isBigQueryLiteralChunk(t models.TokenType) bool {
	switch t {
	case models.TokenTypeSingleQuotedString, models.TokenTypeString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString:
		return true
	}
	return false
}

// parseBigQueryLiteralChunks joins the decoded values but keeps each chunk
// and its own prefix for SQL output. Whitespace or a comment must separate
// chunks, and a single literal cannot combine STRING and BYTES chunks.
func (p *Parser) parseBigQueryLiteralChunks() (ast.Expression, error) {
	first := p.currentPos
	bytes := isBigQueryBytesChunk(p.currentToken.Token.Quote)
	pieces := &ast.StringPieces{}
	var combined strings.Builder
	for isBigQueryLiteralChunk(p.currentToken.Token.Type) {
		if p.currentPos != first && p.currentToken.Start == p.tokens[p.currentPos-1].End && !p.currentToken.Start.IsZero() {
			return nil, p.expectedError("whitespace or comment between BigQuery literal chunks")
		}
		tok := p.currentToken.Token
		if isBigQueryBytesChunk(tok.Quote) != bytes {
			return nil, p.expectedError("BigQuery literal chunks of the same kind (STRING or BYTES)")
		}
		pieces.Texts = append(pieces.Texts, tok.Value)
		pieces.BigQueryPrefixes = append(pieces.BigQueryPrefixes, bigQuerySourceIntroducer(tok.Quote))
		combined.WriteString(tok.Value)
		p.advance()
	}
	lit := p.newStringLiteralFrom(combined.String(), first)
	extras := lit.EnsureExtras()
	extras.Pieces = pieces
	if bytes {
		extras.Prefix = "b"
	}
	return lit, nil
}

func isBigQueryBytesChunk(quote rune) bool {
	return quote == 'b' || quote == 'R' || quote == 'B'
}
