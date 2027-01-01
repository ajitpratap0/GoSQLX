// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// sharedFieldBase is called only at a dot not consumed as part of a
// qualified name. Snowflake positional columns are lexed as placeholders.
func (p *Parser) sharedFieldBase(expr ast.Expression) bool {
	switch x := expr.(type) {
	case *ast.ArraySubscriptExpression, *ast.ArraySliceExpression:
		p.formFlags |= sourceForms
		return p.dialectTyped.SubscriptField()
	case *ast.FieldAccessExpression:
		return p.dialectTyped == dialect.Snowflake
	case *ast.LiteralValue:
		if p.dialectTyped == dialect.Snowflake && x.Type == "placeholder" && (!p.isType(models.TokenTypePeriod) || p.peekTypeAt(1) != models.TokenTypeNumber) {
			s, _ := x.Value.(string)
			return len(s) > 1 && s[0] == '$' && strings.Trim(s[1:], "0123456789") == ""
		}
	}
	return false
}

// parseSubquery is the ordinary unwrapped form used by query operands.
func (p *Parser) parseSubquery() (ast.Statement, error) {
	return p.subqueryBody(false)
}

// Preserve the normal SQL Server diagnostic for unrelated brace syntax.
func (p *Parser) isSharedEscape() bool {
	return p.dialectTyped.ODBCEscapes() && (p.dialectTyped != dialect.SQLServer || ast.ODBCEscapeKindText(p.peekToken().Token.Value) != "")
}
