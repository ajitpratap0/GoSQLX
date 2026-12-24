// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ast

import (
	"strings"
	"testing"
)

func TestNameDots(t *testing.T) {
	type part struct {
		dots      int
		delimited bool
	}
	build := func(parts ...part) (NameDots, bool) {
		var d NameDots
		ok := true
		for _, p := range parts {
			if d, ok = d.AppendPart(p.dots, p.delimited); !ok {
				return 0, false
			}
		}
		return d, true
	}
	for _, tc := range []struct {
		name  string
		parts []part
		want  NameDots
		ok    bool
	}{
		{"plain", []part{{0, false}, {0, true}}, 0, true},
		{`s."a.b"`, []part{{0, false}, {1, true}}, 0b1, true},
		{`"a.b".c`, []part{{1, true}, {0, false}}, 0b10, true},
		{`"a.b"."c.d.e"`, []part{{1, true}, {2, true}}, 0b1011, true},
		{"bare dots separate", []part{{1, false}}, 0, true},
		{"eight dots", []part{{8, true}}, 0xff, true},
		{"nine dots", []part{{9, true}}, 0, false},
		{"last dot that fits", []part{{1, true}, {6, false}}, 0x80, true},
		{"pushed out", []part{{1, true}, {7, false}}, 0, false},
		{"partly pushed out", []part{{2, true}, {6, false}}, 0, false},
		{"last delimited part that fits", []part{{1, true}, {6, true}}, 0xbf, true},
		{"delimited part one dot too long", []part{{1, true}, {7, true}}, 0, false},
		{"eight dots after a plain part", []part{{0, false}, {8, true}}, 0xff, true},
		{"nine dots after a plain part", []part{{0, false}, {9, true}}, 0, false},
		{"bare part of any length", []part{{0, true}, {20, false}}, 0, true},
		{"part after eight dots", []part{{8, true}, {0, false}}, 0, false},
		{"part after seven dots", []part{{7, true}, {0, false}}, 0xfe, true},
	} {
		if got, ok := build(tc.parts...); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %08b, %v; want %08b, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestNameDots_ReplacedName checks that dots recorded for a name do not apply
// to one that replaced it: the marks of the old name's parts are gone.
func TestNameDots_ReplacedName(t *testing.T) {
	id := &Identifier{Table: "a.b", Name: "c", Quotes: NameQuote(0).WithPart(1).WithStyle('"')}
	id.SetNameDots(0b10)
	if got := id.SQL(); got != `"a.b".c` {
		t.Fatalf("SQL() = %s", got)
	}
	id.Table, id.Quotes = "db.t", NameQuoteOf('"').WithPart(0)
	if got := id.SQL(); got != `db.t."c"` {
		t.Errorf("after replacing the qualifier SQL() = %s", got)
	}
	ref := TableReference{Name: "s.a.b", NameQuote: QuotedName('"')}
	ref.SetNameDots(0b1)
	stmt := &SelectStatement{Columns: []Expression{&Identifier{Name: "*"}}, From: []TableReference{ref}}
	if got := stmt.SQL(); got != `SELECT * FROM s."a.b"` {
		t.Errorf("table SQL() = %s", got)
	}
	stmt.From[0].Name, stmt.From[0].NameQuote = "x.y.z", NameQuoteOf('"')
	if got := stmt.SQL(); got != "SELECT * FROM x.y.z" {
		t.Errorf("renamed table SQL() = %s", got)
	}
}

func TestTargetNameDots(t *testing.T) {
	d := GetDeleteStatement()
	d.TableName, d.TableNameQuote = "s.a.b", QuotedName('"')
	d.SetTableNameDots(1)
	if got := d.SQL(); got != `DELETE FROM s."a.b"` {
		t.Errorf("DELETE SQL() = %s", got)
	}
	PutDeleteStatement(d)

	reused := GetDeleteStatement()
	defer PutDeleteStatement(reused)
	reused.TableName, reused.TableNameQuote = "x.y", QuotedName('"')
	if got := reused.SQL(); got != `DELETE FROM x."y"` {
		t.Errorf("after release SQL() = %s", got)
	}

	drop := &DropStatement{ObjectType: "TABLE", Names: []string{"t", "db.s.x.a.b"}, NameQuotes: []NameQuote{0, QuotedName('"').WithPart(1)}}
	drop.SetNameDots(1, 0b101)
	if got := drop.SQL(); got != `DROP TABLE t, db."s.x"."a.b"` {
		t.Errorf("DROP SQL() = %s", got)
	}
	drop.Names[1], drop.NameQuotes[1] = "x.y.z", NameQuoteOf('"')
	if got := drop.SQL(); got != "DROP TABLE t, x.y.z" {
		t.Errorf("after replacing the name SQL() = %s", got)
	}
}

// TestTargetNameDots_EveryNode writes s."a.b" from every node that records
// dots beside its own name field.
func TestTargetNameDots_EveryNode(t *testing.T) {
	const name = "s.a.b"
	q := NameQuoteOf('"').AppendPart(false).AppendPart(true)
	obj := ObjectName{Name: name, Quote: q}
	obj.SetNameDots(1)

	insert := &InsertStatement{TableName: name}
	insert.EnsureExtras().TableNameQuote = q
	insert.SetTableNameDots(1)
	update := &UpdateStatement{TableName: name, TableNameQuote: q}
	update.SetTableNameDots(1)
	replace := &ReplaceStatement{TableName: name, TableNameQuote: q}
	replace.SetTableNameDots(1)
	call := &CallStatement{Name: name, NameQuote: q}
	call.SetNameDots(1)
	table := &CreateTableStatement{Name: name, NameQuote: q}
	table.SetNameDots(1)
	table.Inherits, table.InheritsQuotes = []string{"p", name}, []NameQuote{0, q}
	table.SetInheritsDots(1, 1)
	like := &CreateTableStatement{Name: "t"}
	like.Like, like.SourceQuote = name, q
	like.SetSourceDots(1)
	index := &CreateIndexStatement{Name: name, NameQuote: q, Table: name, TableQuote: q}
	index.SetNameDots(1)
	index.SetTableDots(1)
	view := &CreateViewStatement{Name: name, NameQuote: q}
	view.SetNameDots(1)
	matview := &CreateMaterializedViewStatement{Name: name, NameQuote: q}
	matview.SetNameDots(1)
	matview.To, matview.ToQuote = name, q
	matview.SetToDots(1)
	refresh := &RefreshMaterializedViewStatement{Name: name, NameQuote: q}
	refresh.SetNameDots(1)
	drop := &DropStatement{ObjectType: "INDEX", Names: []string{"i"}}
	drop.OnTable, drop.OnTableQuote = name, q
	drop.SetOnTableDots(1)
	truncate := &TruncateStatement{Tables: []string{"t", name}, TableQuotes: []NameQuote{0, q}}
	truncate.SetTableDots(1, 1)
	alter := &AlterStatement{Type: AlterTypeTable, Name: name, NameQuote: q}
	alter.SetNameDots(1)
	compile := &AlterCompileStatement{ObjectType: "PACKAGE", Name: obj}

	for _, tc := range []struct {
		stmt  interface{ SQL() string }
		count int
	}{
		{insert, 1}, {update, 1}, {replace, 1}, {call, 1}, {table, 2}, {like, 1}, {index, 2},
		{view, 1}, {matview, 2}, {refresh, 1}, {drop, 1}, {truncate, 1}, {alter, 1}, {compile, 1},
	} {
		if got := tc.stmt.SQL(); strings.Count(got, `s."a.b"`) != tc.count {
			t.Errorf("%T: SQL() = %s, want s.\"a.b\" %d time(s)", tc.stmt, got, tc.count)
		}
	}

	// The dots follow the name through a change of delimiter.
	for _, n := range []interface {
		Node
		SQL() string
	}{replace, call, refresh, table, compile} {
		SetNameQuoteStyle(n, '`', false)
		if got := n.SQL(); !strings.Contains(got, "s.`a.b`") || strings.Contains(got, `"`) {
			t.Errorf("%T restyled: SQL() = %s", n, got)
		}
	}
}

func TestNameDots_Parts(t *testing.T) {
	q := NameQuoteOf('"').AppendPart(false).AppendPart(true)
	for _, tc := range []struct {
		name string
		q    NameQuote
		d    NameDots
		want [3]string
		n    int
	}{
		{"a.b", QuotedName('"').WithWhole(), 0, [3]string{"a.b"}, 1},
		{"s.a.b", q, 1, [3]string{"s", "a.b"}, 2},
		{"s.t", 0, 0, [3]string{"s", "t"}, 2},
		{"a.b.c.d", 0, 0, [3]string{"a", "b", "c"}, 4},
	} {
		if got, n := tc.d.Parts(tc.name, tc.q); got != tc.want || n != tc.n {
			t.Errorf("Parts(%q) = %q, %d; want %q, %d", tc.name, got, n, tc.want, tc.n)
		}
	}
	var none []NameDots
	setDotsAt(&none, -1, 1)
	setDotsAt(&none, 3, 0)
	if none != nil || dotsAt(none, 3) != 0 || dotsAt(none, -1) != 0 {
		t.Errorf("recording nothing allocated a list: %v", none)
	}
}

// TestSetNameQuoteStyle_TypedStatements restyles every name of the typed
// statements that hold ObjectNames or their own quote marks.
func TestSetNameQuoteStyle_TypedStatements(t *testing.T) {
	q := QuotedName('"')
	name := func(s string) ObjectName { return ObjectName{Name: s, Quote: q} }
	names := func(s string) []ObjectName { return []ObjectName{name(s)} }

	trigger := &CreateTriggerStatement{
		Name: name("n 1"), Table: name("n 2"), FromTable: name("n 3"),
		Referencing:   []TriggerReferencing{{TransitionRelationName: name("n 4")}},
		OrderTriggers: names("n 5"),
		Exec:          &TriggerExecBody{FuncDesc: FunctionDesc{Name: name("n 6")}},
	}
	copyInto := &CopyIntoStatement{Into: name("n 1"), From: name("n 2"), Columns: names("n 3")}
	log := &MaterializedViewLogStatement{Table: name("n 1"), StagingLog: name("n 2"), WithColumns: names("n 3")}
	task := &CreateTaskStatement{Name: name("n 1"), After: names("n 2")}
	compile := &AlterCompileStatement{Name: name("n 1")}
	multi := &MultiTableInsert{Branches: []MultiInsertBranch{{Into: []MultiInsertInto{{Table: "n 1", TableQuote: q}}}}}
	insert := &InsertStatement{TableName: "t"}
	insert.EnsureExtras().MultiTable = multi
	insert.Extras.LogErrors = &LogErrorsClause{Into: "n 2", IntoQuote: q}
	policy := &AlterPolicyOperation{Table: "n 1", TableQuote: q}
	table := &CreateTableStatement{Name: "t"}
	table.Constraints = []TableConstraint{{Tail: &ConstraintTail{UsingIndex: &ConstraintUsingIndex{Name: "n 1", NameQuote: q}}}}

	for _, n := range []Node{trigger, copyInto, log, task, compile, insert, table} {
		SetNameQuoteStyle(n, '`', false)
	}
	SetNameQuoteStyle(&AlterStatement{Type: AlterTypePolicy, Operation: policy}, '`', false)

	for i, got := range []NameQuote{
		trigger.Name.Quote, trigger.Table.Quote, trigger.FromTable.Quote,
		trigger.Referencing[0].TransitionRelationName.Quote, trigger.OrderTriggers[0].Quote, trigger.Exec.FuncDesc.Name.Quote,
		copyInto.Into.Quote, copyInto.From.Quote, copyInto.Columns[0].Quote,
		log.Table.Quote, log.StagingLog.Quote, log.WithColumns[0].Quote,
		task.Name.Quote, task.After[0].Quote, compile.Name.Quote,
		multi.Branches[0].Into[0].TableQuote, insert.Extras.LogErrors.IntoQuote, policy.TableQuote,
		table.Constraints[0].Tail.UsingIndex.NameQuote,
	} {
		if got.Style() != '`' || !got.Part(0) {
			t.Errorf("name %d: style %q, delimited %v; want a backtick and still delimited", i, got.Style(), got.Part(0))
		}
	}
}
