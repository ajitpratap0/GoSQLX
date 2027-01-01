// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// HasRecordDefinition reports whether the aliases declare the result types
// of a PostgreSQL table function.
func (t *TableReference) HasRecordDefinition() bool {
	return t.ColumnAliases != nil && len(t.ColumnAliases.Types) != 0
}

func appendRecordCollationChildren(nodes []Node, list *ColumnAliasList) []Node {
	if list != nil {
		for _, coll := range list.Collations {
			if coll != nil {
				nodes = append(nodes, coll)
			}
		}
	}
	return nodes
}

// MarkPostgreSQLForms records that the parser encountered PostgreSQL syntax
// that a translator must check before applying target-dialect rewrites.
func (a *AST) MarkPostgreSQLForms() { a.writableTail().postgresForms = true }

// HasPostgreSQLForms reports the parser's annotation for dialect translation.
func (a *AST) HasPostgreSQLForms() bool { return a.tail != nil && a.tail.postgresForms }
