// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

// ParallelWithStatement is one ClickHouse query executing independent
// statements concurrently. Statements are stored in source order.
type ParallelWithStatement struct{ Statements []Statement }

func (*ParallelWithStatement) statementNode()       {}
func (*ParallelWithStatement) TokenLiteral() string { return "PARALLEL WITH" }
func (s *ParallelWithStatement) Children() []Node {
	out := make([]Node, len(s.Statements))
	for i, stmt := range s.Statements {
		out[i] = stmt
	}
	return out
}
func (s *ParallelWithStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *ParallelWithStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	for i, stmt := range s.Statements {
		if i != 0 {
			b.WriteString(st.sep())
			b.WriteString(st.kw("PARALLEL WITH"))
			b.WriteByte(' ')
		}
		b.WriteString(st.stmtText(stmt))
	}
	return b.String()
}
