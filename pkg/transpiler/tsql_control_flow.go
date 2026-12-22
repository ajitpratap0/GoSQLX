// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// tsqlControlFlowSlot is a statement slot whose typed IF or WHILE statement
// was replaced by its verbatim form.
type tsqlControlFlowSlot struct {
	slot          *ast.Statement
	typed, opaque ast.Statement
}

// opaqueTSQLControlFlow replaces each typed SQL Server IF and WHILE statement
// (#861 S3) at the top level and in BEGIN ... END and TRY ... CATCH bodies
// with the verbatim statement the parser produced before it typed them: a
// UtilityStatement of kind IF or WHILE with the source text. The transpiler
// has no rewrite for T-SQL control flow. Across dialects it keeps the
// statement as written and refuses it as procedural code of its dialect
// (isTopCompoundKind), so every stage sees the tree it saw before, and the
// refusal, its position and the order of refusals stay as they were. Nothing
// inside the statement is rewritten, checked or bound as a parameter.
//
// The returned function puts the typed statements back, so the tree is
// released whole; it must run before the tree is released.
func opaqueTSQLControlFlow(stmts []ast.Statement) (restore func()) {
	if !hasTSQLControlFlow(stmts) {
		return noRestore // no allocation for the scripts that have none
	}
	var slots []tsqlControlFlowSlot
	replaceTSQLControlFlow(stmts, &slots)
	return func() {
		for _, s := range slots {
			if *s.slot == s.opaque {
				*s.slot = s.typed
			}
		}
	}
}

func noRestore() {}

// hasTSQLControlFlow reports whether opaqueTSQLControlFlow has a statement
// to replace in list.
func hasTSQLControlFlow(list []ast.Statement) bool {
	for _, stmt := range list {
		switch s := stmt.(type) {
		case *ast.IfStatement, *ast.WhileStatement:
			return true
		case *ast.BlockStatement:
			if hasTSQLControlFlow(s.Body) {
				return true
			}
		case *ast.TryCatchStatement:
			if hasTSQLControlFlow(s.Try) || hasTSQLControlFlow(s.Catch) {
				return true
			}
		}
	}
	return false
}

func replaceTSQLControlFlow(list []ast.Statement, slots *[]tsqlControlFlowSlot) {
	for i := range list {
		var opaque *ast.UtilityStatement
		switch s := list[i].(type) {
		case *ast.IfStatement:
			opaque = &ast.UtilityStatement{Kind: "IF", Text: s.Text, Pos: s.Pos}
		case *ast.WhileStatement:
			opaque = &ast.UtilityStatement{Kind: "WHILE", Text: s.Text, Pos: s.Pos}
		case *ast.BlockStatement:
			replaceTSQLControlFlow(s.Body, slots)
		case *ast.TryCatchStatement:
			replaceTSQLControlFlow(s.Try, slots)
			replaceTSQLControlFlow(s.Catch, slots)
		}
		if opaque != nil {
			*slots = append(*slots, tsqlControlFlowSlot{slot: &list[i], typed: list[i], opaque: opaque})
			list[i] = opaque
		}
	}
}
