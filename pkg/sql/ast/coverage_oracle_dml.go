// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// PartitionExtension selects a partition or subpartition of a DML target by
// its Name or by the partition key values in ForValues.
type PartitionExtension struct {
	Name         *Identifier
	ForValues    []Expression
	Subpartition bool
}

func (*PartitionExtension) expressionNode() {}

// TokenLiteral returns PARTITION or SUBPARTITION, with FOR for a value key.
func (p *PartitionExtension) TokenLiteral() string {
	if p.Subpartition {
		if len(p.ForValues) != 0 {
			return "SUBPARTITION FOR"
		}
		return "SUBPARTITION"
	}
	if len(p.ForValues) != 0 {
		return "PARTITION FOR"
	}
	return "PARTITION"
}

// Children returns the name or the partition key values.
func (p *PartitionExtension) Children() []Node {
	if p.Name != nil {
		return []Node{p.Name}
	}
	return nodifyExpressions(p.ForValues)
}

// SQL renders the partition extension with uppercase keywords.
func (p *PartitionExtension) SQL() string { return p.RenderSQL(DDLStyle{}) }

// RenderSQL renders the partition extension for the formatter.
func (p *PartitionExtension) RenderSQL(st DDLStyle) string {
	if p == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	p.writePartitionExtension(buf, st)
	return buf.String()
}

func (p *PartitionExtension) writePartitionExtension(buf *bytes.Buffer, st DDLStyle) {
	st.writeKw(buf, p.TokenLiteral())
	buf.WriteString(" (")
	if p.Name != nil {
		writeTableAliasQ(buf, p.Name.Name, st.nq(p.Name.Quotes))
	} else {
		st.writeExprList(buf, p.ForValues)
	}
	buf.WriteByte(')')
}

func (p *PartitionExtension) release(mode releaseMode) {
	if p != nil {
		releaseExpression(p, mode)
	}
}

func writeDMLPartitionExtension(buf *bytes.Buffer, part *PartitionExtension) {
	if part != nil {
		buf.WriteByte(' ')
		part.writePartitionExtension(buf, DDLStyle{})
	}
}
