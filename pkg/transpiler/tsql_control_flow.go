// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// tsqlControlFlowSlot is a statement slot whose typed T-SQL statement
// was replaced by its verbatim form.
type tsqlControlFlowSlot struct {
	slot          *ast.Statement
	typed, opaque ast.Statement
}

// opaqueTSQLControlFlow restores the pre-typing representation before any
// cross-dialect rewrite. This preserves successful output as well as refusals.
// IF and WHILE already cover their whole body. BEGIN and TRY/CATCH keep
// their structure, so replace the individual statements inside them.
//
// The returned function puts the typed statements back, so the tree is
// released whole; it must run before the tree is released.
func opaqueTSQLControlFlow(stmts []ast.Statement) (restore func()) {
	var slots []tsqlControlFlowSlot
	replaceTSQLControlFlow(stmts, &slots, false)
	if len(slots) == 0 {
		return noRestore
	}
	return restoreTSQLSlots(slots)
}

// Capture the completed slice by value so a script with no replacements
// does not allocate a captured slice header.
func restoreTSQLSlots(slots []tsqlControlFlowSlot) func() {
	return func() {
		for _, s := range slots {
			if *s.slot == s.opaque {
				*s.slot = s.typed
			}
		}
	}
}

func noRestore() {}

func replaceTSQLControlFlow(list []ast.Statement, slots *[]tsqlControlFlowSlot, trigger bool) {
	for i := range list {
		replaceTSQLSlot(&list[i], slots, trigger)
	}
}

func replaceTSQLSlot(slot *ast.Statement, slots *[]tsqlControlFlowSlot, trigger bool) {
	var opaque ast.Statement
	switch s := (*slot).(type) {
	case *ast.DeclareStatement:
		if s.BigQuery {
			return
		}
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.SetVariableStatement:
		opaque = &ast.SetStatement{Name: s.Variable, Text: s.Text, Pos: s.Pos}
	case *ast.PrintStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.ReturnStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.ThrowStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.RaiserrorStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.WaitForStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.ExecStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.BreakStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.ContinueStatement:
		opaque = &ast.UtilityStatement{Kind: ast.StatementKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.CreateRoutineStatement:
		if s.BigQuery != nil {
			return
		}
		opaque = &ast.UtilityStatement{Kind: routineKind(s), Text: s.Text, Pos: s.Pos}
	case *ast.CreateTriggerStatement:
		if s.TableFirst {
			replaceTSQLControlFlow(s.Body, slots, true)
		}
	case *ast.IfStatement:
		// S3 left trigger conditionals typed. Preserve their structure
		// and replace only their newly typed children.
		if trigger {
			for _, branch := range s.Branches {
				replaceTSQLSlot(&branch.Then, slots, true)
			}
			replaceTSQLSlot(&s.Else, slots, true)
			return
		}
		opaque = &ast.UtilityStatement{Kind: "IF", Text: s.Text, Pos: s.Pos}
	case *ast.WhileStatement:
		if trigger {
			replaceTSQLSlot(&s.Body, slots, true)
			return
		}
		opaque = &ast.UtilityStatement{Kind: "WHILE", Text: s.Text, Pos: s.Pos}
	case *ast.BlockStatement:
		replaceTSQLControlFlow(s.Body, slots, trigger)
	case *ast.TryCatchStatement:
		replaceTSQLControlFlow(s.Try, slots, trigger)
		replaceTSQLControlFlow(s.Catch, slots, trigger)
	}
	if opaque != nil {
		*slots = append(*slots, tsqlControlFlowSlot{slot: slot, typed: *slot, opaque: opaque})
		*slot = opaque
	}
}

// routineKind is the kind a routine definition is refused by. PROC is only a
// spelling of PROCEDURE, so both get the same refusal.
func routineKind(s *ast.CreateRoutineStatement) string {
	if s.Alter {
		return "ALTER " + s.Kind
	}
	return "CREATE " + s.Kind
}
