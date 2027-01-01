// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) maybeRedshiftIAMGrant() (ast.Statement, error) {
	start := p.currentPos
	revoke := p.isUnquotedWord("REVOKE")
	direction := "TO"
	if revoke {
		direction = "FROM"
	}
	// The generic GRANT/REVOKE parser owns statements with ordinary grantees.
	// IAM_ROLE is also a legal bare name, so require the following string.
	for i := start + 1; i+2 < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return nil, nil
		}
		if p.utilityWord(i) == direction {
			if p.utilityWord(i+1) == "IAM_ROLE" && p.isStringLiteralAt(i+2-start) {
				return p.parseRedshiftIAMGrant(revoke, direction)
			}
			return nil, nil
		}
	}
	return nil, nil
}

func (p *Parser) parseRedshiftIAMGrant(revoke bool, direction string) (*ast.RedshiftIAMGrantStatement, error) {
	s := &ast.RedshiftIAMGrantStatement{Revoke: revoke}
	p.advance() // GRANT or REVOKE
	s.GrantOptionFor = revoke && p.acceptWords("GRANT", "OPTION", "FOR")
	for {
		word := p.wordAt(0)
		switch word {
		case "ALL", "CREATE", "USAGE", "ALTER", "DROP", "SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES":
			p.advance()
		default:
			return nil, p.expectedError("schema or external table privilege")
		}
		if word == "ALL" && p.acceptWords("PRIVILEGES") {
			word = "ALL PRIVILEGES"
		}
		s.Privileges = append(s.Privileges, word)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.acceptWords("ON") {
		return nil, p.expectedError("ON after privilege list")
	}
	switch {
	case p.acceptWords("SCHEMA"):
		s.ObjectKind = "SCHEMA"
	case p.acceptWords("EXTERNAL", "TABLE"):
		s.ObjectKind = "EXTERNAL TABLE"
	default:
		return nil, p.expectedError("SCHEMA or EXTERNAL TABLE for an IAM_ROLE grant")
	}

	var ok bool
	if s.Objects, ok = p.decodeObjectNames(); !ok || !p.acceptWords(direction) {
		return nil, p.expectedError("object name list followed by " + direction)
	}
	for {
		if !p.acceptWords("IAM_ROLE") || !p.isStringLiteral() {
			return nil, p.expectedError("IAM_ROLE and role ARN string")
		}
		arn := p.newStringLiteral(p.parseStringLiteral())
		s.Roles = append(s.Roles, arn)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if s.Revoke {
		s.Cascade = p.acceptWords("CASCADE")
		s.Restrict = !s.Cascade && p.acceptWords("RESTRICT")
	} else {
		s.WithGrantOption = p.acceptWords("WITH", "GRANT", "OPTION")
	}
	return s, nil
}
