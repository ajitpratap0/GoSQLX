// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// OrderByAll is the ALL sort key of a DuckDB aggregate call.
type OrderByAll struct{}

func (*OrderByAll) expressionNode()      {}
func (*OrderByAll) TokenLiteral() string { return "ALL" }
func (*OrderByAll) Children() []Node     { return nil }
func (*OrderByAll) SQL() string          { return "ALL" }
