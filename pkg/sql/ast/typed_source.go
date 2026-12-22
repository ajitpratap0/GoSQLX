// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "hash/maphash"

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
			n.Text, n.sourceSum = text, tsqlSourceSum(n)
		}
	case *TryCatchStatement:
		if n != nil {
			n.Text, n.sourceSum = text, tsqlSourceSum(n)
		}
	case *IfStatement:
		if n != nil {
			n.Text, n.sourceSum = text, tsqlSourceSum(n)
		}
	case *WhileStatement:
		if n != nil {
			n.Text, n.sourceSum = text, tsqlSourceSum(n)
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
			return currentTSQLText(n, n.Text, n.sourceSum)
		}
	case *TryCatchStatement:
		if n != nil {
			return currentTSQLText(n, n.Text, n.sourceSum)
		}
	case *IfStatement:
		if n != nil {
			return currentTSQLText(n, n.Text, n.sourceSum)
		}
	case *WhileStatement:
		if n != nil {
			return currentTSQLText(n, n.Text, n.sourceSum)
		}
	}
	if text == "" || (recorded != "" && render() != recorded) {
		return ""
	}
	return text
}

// tsqlSourceSeed seeds tsqlSourceSum; sums are compared within the process only.
var tsqlSourceSeed = maphash.MakeSeed()

// tsqlSourceSum returns a checksum of how a T-SQL block, TRY ... CATCH, IF or
// WHILE renders. These statements can be large and every parsed one is
// recorded, so the parser keeps a sum instead of the rendering itself. It is
// never 0, which means that nothing was recorded.
func tsqlSourceSum(s Statement) uint64 {
	buf := getBuf()
	defer putBuf(buf)
	switch s.(type) {
	case *BlockStatement, *TryCatchStatement:
		writeTSQLBlock(buf, s, nil, 0)
	default:
		writeTSQLConditional(buf, s, nil, 0)
	}
	return maphash.Bytes(tsqlSourceSeed, buf.Bytes()) | 1
}

// currentTSQLText is CurrentSourceText for the statements of tsqlSourceSum.
func currentTSQLText(s Statement, text string, recorded uint64) string {
	if text == "" || (recorded != 0 && tsqlSourceSum(s) != recorded) {
		return ""
	}
	return text
}
