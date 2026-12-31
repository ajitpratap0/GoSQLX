// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

func (p *Parser) postgresAlterOf(op *ast.AlterTableOperation, not bool) (*ast.AlterTableOperation, error) {
	p.markPostgreSQLForm()
	p.advance() // OF or NOT
	if not {
		p.advance() // OF
		op.Type = ast.AlterTableNotOf
		return op, nil
	}
	start, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "composite type after OF")
	}
	op.Type = ast.AlterTableOf
	op.OfType = &ast.ObjectName{Name: name, Quote: quote}
	if p.hasLostDelimiter != noted {
		op.OfType.SetNameDots(p.recoverNameDots(start))
	}
	return op, nil
}
