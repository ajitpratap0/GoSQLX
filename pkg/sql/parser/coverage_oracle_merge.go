// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// Oracle permits the target's qualifier on columns of a MERGE INSERT.
// Keep each qualified name as an Identifier, alongside the unqualified
// names used by the existing API.
func (p *Parser) parseCoverageOracleMergeInsertColumn(action *ast.MergeAction) error {
	expr, err := p.parseAssignmentColumn()
	if err != nil {
		return err
	}
	id := expr.(*ast.Identifier)
	for len(action.InsertColumnRefs) < len(action.Columns) {
		action.InsertColumnRefs = append(action.InsertColumnRefs, nil)
	}
	action.InsertColumnRefs = append(action.InsertColumnRefs, id)
	if id.Quotes.Part(0) {
		quote := ast.QuotedName(id.Quotes.Style())
		action.ColumnQuotes = nameQuoteList(action.ColumnQuotes, len(action.Columns), quote)
	}
	action.Columns = append(action.Columns, id.Name)
	return nil
}
