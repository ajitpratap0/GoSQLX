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
	nodes = append(nodes,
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
		(*AlterCompileStatement)(nil), &UtilityStatement{Text: text}} {
		SetSourceText(s, text)
		if got := CurrentSourceText(s); got != "" {
			t.Errorf("%T: %q", s, got)
		}
	}
}
