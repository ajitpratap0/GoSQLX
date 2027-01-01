// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

func writeOracleStorageOptions(buf *bytes.Buffer, params []OptionParam, st DDLStyle) {
	buf.WriteString(" (")
	for i := range params {
		param := &params[i]
		if i > 0 {
			buf.WriteByte(' ')
		}
		st.writeKw(buf, KeywordWordsText(param.Name))
		buf.WriteByte(' ')
		st.writeKw(buf, KeywordWordsText(param.Value))
	}
	buf.WriteByte(')')
}

func releaseIndexPartitions(x *CreateIndexExtras, mode releaseMode) {
	if x.Partitioning != nil {
		putExpressions(x.Partitioning.Boundary, mode)
		releasePartitionByExtras(x.Partitioning, mode)
	}
	releaseIndexPartitionDefinitions(x.PartitionDefs, mode)
}

func releaseIndexPartitionDefinitions(defs []PartitionDefinition, mode releaseMode) {
	for i := range defs {
		d := &defs[i]
		putExpressions(d.Values, mode)
		putExpressions(d.InValues, mode)
		releaseExpression(d.LessThan, mode)
		releaseExpression(d.From, mode)
		releaseExpression(d.To, mode)
		releaseIndexPartitionDefinitions(d.SubPartitions, mode)
	}
}
