// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

type parseFormFlags uint8

const (
	skipStatementChecks parseFormFlags = 1 << iota
	postgresExtendedForms
	// freeFormType is set by parseColumnType when a SQLite type used free-form
	// type words (a INTEGER name TEXT).
	freeFormType
	sourceForms // see ast.AST.MarkSourceForms
)

func (p *Parser) markPostgreSQLForm() { p.formFlags |= postgresExtendedForms }

func (p *Parser) writeParseAnnotations(tree *ast.AST) {
	if p.hasLostDelimiter {
		tree.NoteLostNameDelimiter(p.lostDelimiter)
	}
	if p.formFlags&postgresExtendedForms != 0 {
		tree.MarkPostgreSQLForms()
	}
	if p.formFlags&sourceForms != 0 {
		tree.MarkSourceForms()
	}
}
