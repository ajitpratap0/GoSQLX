// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// RedshiftUnpivotSource is a Redshift FROM item that enumerates an object
// addressed through a SUPER value, such as UNPIVOT c.arr[0].object.
type RedshiftUnpivotSource struct {
	Path Expression
}

func (*RedshiftUnpivotSource) statementNode()       {}
func (*RedshiftUnpivotSource) TokenLiteral() string { return "UNPIVOT" }
func (s *RedshiftUnpivotSource) Children() []Node {
	if s.Path == nil {
		return nil
	}
	return []Node{s.Path}
}
func (s *RedshiftUnpivotSource) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}
func (s *RedshiftUnpivotSource) writeSQL(buf *bytes.Buffer) {
	buf.WriteString("UNPIVOT ")
	writeExpr(buf, s.Path)
}

func redshiftSubscriptedField(field *FieldAccessExpression) bool {
	for field != nil && field.Bare {
		switch src := field.Expr.(type) {
		case *ArraySubscriptExpression:
			return true
		case *FieldAccessExpression:
			field = src
		default:
			return false
		}
	}
	return false
}
