// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "testing"

func TestCurrentSourceText(t *testing.T) {
	const text = "source text"
	type node struct {
		stmt   Statement
		change func()
	}
	var nodes []node
	copyInto := &CopyIntoStatement{Into: ObjectName{Name: "t"}, FromLocation: "@s"}
	trigger := &CreateTriggerStatement{Name: ObjectName{Name: "g"}, Table: ObjectName{Name: "t"}}
	task := &CreateTaskStatement{Name: ObjectName{Name: "k"}, Body: &UtilityStatement{Kind: "CALL", Text: "CALL p()"}}
	mvlog := &MaterializedViewLogStatement{Table: ObjectName{Name: "t"}}
	compile := &AlterCompileStatement{ObjectType: "PACKAGE", Name: ObjectName{Name: "p"}}
	leaf := func() *UtilityStatement { return &UtilityStatement{Kind: "PRINT", Text: "PRINT 1"} }
	inBlock, inTry, inIf, inWhile := leaf(), leaf(), leaf(), leaf()
	nodes = append(nodes,
		node{&BlockStatement{Body: []Statement{inBlock}}, func() { inBlock.Text = "PRINT 2" }},
		node{&TryCatchStatement{Try: []Statement{inTry}}, func() { inTry.Text = "PRINT 2" }},
		node{&IfStatement{Branches: []*IfBranch{{Condition: &Identifier{Name: "@x"}, Then: inIf}}}, func() { inIf.Text = "PRINT 2" }},
		node{&WhileStatement{Condition: &Identifier{Name: "@x"}, Body: inWhile}, func() { inWhile.Text = "PRINT 2" }},
		node{copyInto, func() { copyInto.FromLocation = "@other" }},
		node{trigger, func() { trigger.Table.Name = "u" }},
		node{task, func() { task.Body.(*UtilityStatement).Text = "CALL q()" }},
		node{mvlog, func() { mvlog.Table.Name = "u" }},
		node{compile, func() { compile.Name.Name = "q" }},
	)
	for _, n := range nodes {
		if got := CurrentSourceText(n.stmt); got != "" {
			t.Errorf("%T without text: %q", n.stmt, got)
		}
		SetSourceText(n.stmt, text)
		if got := CurrentSourceText(n.stmt); got != text {
			t.Errorf("%T recorded: %q, want %q", n.stmt, got, text)
		}
		n.change()
		if got := CurrentSourceText(n.stmt); got != "" {
			t.Errorf("%T changed after recording: %q, want stale", n.stmt, got)
		}
	}
	// Text set directly, as in a hand-built tree, is trusted.
	if got := CurrentSourceText(&CreateTaskStatement{Text: text}); got != text {
		t.Errorf("hand-built: %q", got)
	}
	// Nil nodes and other statements.
	for _, s := range []Statement{(*CopyIntoStatement)(nil), (*CreateTriggerStatement)(nil),
		(*CreateTaskStatement)(nil), (*MaterializedViewLogStatement)(nil),
		(*AlterCompileStatement)(nil), (*BlockStatement)(nil), (*TryCatchStatement)(nil),
		(*IfStatement)(nil), (*WhileStatement)(nil), &UtilityStatement{Text: text}} {
		SetSourceText(s, text)
		if got := CurrentSourceText(s); got != "" {
			t.Errorf("%T: %q", s, got)
		}
	}
}

// Every top-level T-SQL block, TRY ... CATCH, IF and WHILE is recorded when it
// is parsed, so recording must not allocate.
func TestSetSourceTextTSQLNoAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops buffers at random under the race detector")
	}
	drop := &DropStatement{ObjectType: "TABLE", Names: []string{"dbo.t"}}
	stmt := &IfStatement{Branches: []*IfBranch{{Condition: &Identifier{Name: "@x"}, Then: &BlockStatement{Body: []Statement{drop}}}}}
	if n := testing.AllocsPerRun(200, func() { SetSourceText(stmt, "text") }); n != 0 {
		t.Errorf("got %v allocations, want 0", n)
	}
}
