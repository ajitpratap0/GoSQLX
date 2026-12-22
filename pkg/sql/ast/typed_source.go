// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// SetSourceText sets the Text of s, one of the typed forms of formerly
// verbatim statements (CopyIntoStatement, CreateTriggerStatement,
// CreateTaskStatement, MaterializedViewLogStatement, AlterCompileStatement and
// the T-SQL BlockStatement, TryCatchStatement, IfStatement, WhileStatement),
// and records how s renders now, so that CurrentSourceText can tell whether
// s has been changed since. The parser calls it once the node is built;
// for the T-SQL statements, which nest, only for the outermost one, whose
// rendering covers the ones inside it. It does nothing for other statements.
func SetSourceText(s Statement, text string) {
	switch n := s.(type) {
	case *CopyIntoStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *CreateTriggerStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *CreateTaskStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *MaterializedViewLogStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *AlterCompileStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *BlockStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *TryCatchStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *IfStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	case *WhileStatement:
		if n != nil {
			n.Text, n.sourceSQL = text, n.SQL()
		}
	}
}

// CurrentSourceText returns the Text of s, one of the statements
// SetSourceText handles, while it still describes s: when s renders as it
// did when SetSourceText recorded the text, or when the text was set
// directly (a hand-built node is trusted). It returns "" when s has no text,
// when its fields or nested nodes were changed after parsing (so the text is
// stale), and for other statements. Text-based analysis (the security
// scanner) uses it to fall back to the node's fields once the text is stale.
func CurrentSourceText(s Statement) string {
	var text, recorded string
	var render func() string
	switch n := s.(type) {
	case *CopyIntoStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *CreateTriggerStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *CreateTaskStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *MaterializedViewLogStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *AlterCompileStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *BlockStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *TryCatchStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *IfStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	case *WhileStatement:
		if n != nil {
			text, recorded, render = n.Text, n.sourceSQL, n.SQL
		}
	}
	if text == "" || (recorded != "" && render() != recorded) {
		return ""
	}
	return text
}
