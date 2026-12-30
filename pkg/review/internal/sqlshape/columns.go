// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package sqlshape identifies simple column expressions for offline review.
package sqlshape

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Unparen removes transparent parentheses from a parsed expression.
func Unparen(expr ast.Expression) ast.Expression {
	for {
		p, ok := expr.(*ast.ParenthesizedExpression)
		if !ok {
			return expr
		}
		expr = p.Expr
	}
}

// ValueFunction reports bare SQL values that can parse as identifiers.
func ValueFunction(name string) bool {
	switch strings.ToUpper(name) {
	case "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "LOCALTIME", "LOCALTIMESTAMP",
		"CURRENT_USER", "SESSION_USER", "SYSTEM_USER", "USER", "CURRENT_ROLE", "CURRENT_CATALOG",
		"CURRENT_SCHEMA", "CURRENT_PATH", "SYSDATE", "SYSTIMESTAMP", "ROWNUM":
		return true
	}
	return false
}

// UncertainReference rejects names whose interpretation the case-folded
// catalog cannot establish. A quoted predicate might otherwise appear to
// prove a different column is non-null.
func UncertainReference(s *ast.SelectStatement) bool {
	uncertain := false
	ast.Inspect(s, func(node ast.Node) bool {
		if id, ok := node.(*ast.Identifier); ok && (id.Quoted || id.Quotes != 0 || id.QuoteStyle != 0 || (id.Table == "" && ValueFunction(id.Name))) {
			uncertain = true
		}
		return !uncertain
	})
	return uncertain
}
