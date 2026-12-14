// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"strings"
	"testing"
)

// Hand-built typed nodes (#1047) render from their fields; Text is not used.
func TestTypedUtility_SQLFromFields(t *testing.T) {
	tests := []struct {
		name string
		stmt interface {
			Statement
			SQL() string
			RenderSQL(DDLStyle) string
		}
		want string
	}{
		{"copy into table", &CopyIntoStatement{
			Into:         ObjectName{Name: "t"},
			FromLocation: "@s/p/",
			Options: []StatementOption{
				{Name: "FILE_FORMAT", Form: OptionEquals, Options: []StatementOption{{Name: "TYPE", Form: OptionEquals, Value: "CSV"}}},
				{Name: "ON_ERROR", Form: OptionEquals, Value: "CONTINUE"},
			},
			Text: "ignored",
		}, "COPY INTO t FROM @s/p/ FILE_FORMAT = (TYPE = CSV) ON_ERROR = CONTINUE"},
		{"copy into location", &CopyIntoStatement{
			IntoLocation: "@out/",
			FromQuery:    &SelectStatement{Columns: []Expression{&Identifier{Name: "a"}}, From: []TableReference{{Name: "t"}}},
		}, "COPY INTO @out/ FROM (SELECT a FROM t)"},
		{"pg trigger", &CreateTriggerStatement{
			Name:    ObjectName{Name: "trg"},
			Period:  TriggerPeriodBefore,
			Events:  []TriggerEvent{{Type: TriggerEventUpdate, Columns: []Identifier{{Name: "a"}}}, {Type: TriggerEventDelete}},
			Table:   ObjectName{Name: "t"},
			ForEach: true,
			When:    &ParenthesizedExpression{Expr: &BinaryExpression{Left: &Identifier{Table: "NEW", Name: "a"}, Operator: ">", Right: &LiteralValue{Value: "1", Type: "int"}}},
			Exec:    &TriggerExecBody{ExecType: TriggerExecBodyFunction, FuncDesc: FunctionDesc{Name: ObjectName{Name: "f"}}},
		}, "CREATE TRIGGER trg BEFORE UPDATE OF a OR DELETE ON t FOR EACH ROW WHEN (NEW.a > 1) EXECUTE FUNCTION f()"},
		{"sqlite trigger block", &CreateTriggerStatement{
			Name:      ObjectName{Name: "trg"},
			Period:    TriggerPeriodUnspecified,
			Events:    []TriggerEvent{{Type: TriggerEventInsert}},
			Table:     ObjectName{Name: "t"},
			BodyBlock: true,
			Body:      []Statement{&DeleteStatement{TableName: "u"}},
		}, "CREATE TRIGGER trg INSERT ON t BEGIN DELETE FROM u; END"},
		{"task", &CreateTaskStatement{
			OrReplace: true,
			Name:      ObjectName{Name: "tk"},
			Options:   []StatementOption{{Name: "WAREHOUSE", Form: OptionEquals, Value: "wh"}},
			After:     []ObjectName{{Name: "a"}, {Name: "b"}},
			Body:      &SelectStatement{Columns: []Expression{&LiteralValue{Value: "1", Type: "int"}}},
		}, "CREATE OR REPLACE TASK tk WAREHOUSE = wh AFTER a, b AS SELECT 1"},
		{"mview log", &MaterializedViewLogStatement{
			Table: ObjectName{Name: "t"}, With: true, WithItems: []string{"ROWID"}, NewValues: "INCLUDING",
		}, "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID INCLUDING NEW VALUES"},
		{"drop mview log", &MaterializedViewLogStatement{Drop: true, Table: ObjectName{Name: "s.t"}}, "DROP MATERIALIZED VIEW LOG ON s.t"},
		{"compile", &AlterCompileStatement{ObjectType: "PACKAGE", Name: ObjectName{Name: "p"}, Unit: "BODY", ReuseSettings: true},
			"ALTER PACKAGE p COMPILE BODY REUSE SETTINGS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.stmt.SQL(); got != tc.want {
				t.Fatalf("SQL() = %q\n         want %q", got, tc.want)
			}
			// RenderSQL applies the style's keyword case.
			lower := tc.stmt.RenderSQL(DDLStyle{Keyword: strings.ToLower})
			if !strings.HasPrefix(lower, strings.ToLower(strings.Fields(tc.want)[0])+" ") {
				t.Fatalf("RenderSQL(lower) = %q", lower)
			}
		})
	}
}

// Children exposes the nested expressions and statements, so Walk and
// Inspect reach a trigger or task body.
func TestTypedUtility_ChildrenAndWalk(t *testing.T) {
	when := &Identifier{Name: "w"}
	body := &DeleteStatement{TableName: "u"}
	trg := &CreateTriggerStatement{When: when, Body: []Statement{body}}
	if kids := trg.Children(); len(kids) != 2 || kids[0] != Node(when) || kids[1] != Node(body) {
		t.Fatalf("trigger Children = %v", kids)
	}
	found := false
	Inspect(trg, func(n Node) bool {
		if n == Node(body) {
			found = true
		}
		return true
	})
	if !found {
		t.Fatal("Inspect did not reach the trigger body")
	}
	task := &CreateTaskStatement{When: when, Body: body}
	if kids := task.Children(); len(kids) != 2 {
		t.Fatalf("task Children = %v", kids)
	}
	q := &SelectStatement{}
	cp := &CopyIntoStatement{FromQuery: q}
	if kids := cp.Children(); len(kids) != 1 || kids[0] != Node(q) {
		t.Fatalf("copy Children = %v", kids)
	}
	if kids := (&AlterCompileStatement{}).Children(); len(kids) != 0 {
		t.Fatalf("compile Children = %v", kids)
	}
}

// The kinds are those of the verbatim statements the nodes replace.
func TestTypedUtility_TokenLiteral(t *testing.T) {
	for stmt, want := range map[Statement]string{
		&CopyIntoStatement{}:                       "COPY",
		&CreateTriggerStatement{}:                  "CREATE TRIGGER",
		&CreateTaskStatement{}:                     "CREATE TASK",
		&MaterializedViewLogStatement{}:            "CREATE MATERIALIZED VIEW LOG",
		&MaterializedViewLogStatement{Drop: true}:  "DROP MATERIALIZED VIEW LOG",
		&AlterCompileStatement{ObjectType: "TYPE"}: "ALTER TYPE",
	} {
		if got := StatementKind(stmt); got != want {
			t.Errorf("%T: StatementKind = %q, want %q", stmt, got, want)
		}
	}
}

// Releasing a tree releases the nodes' children and clears the nodes; nil
// nodes are ignored.
func TestTypedUtility_Release(t *testing.T) {
	trg := &CreateTriggerStatement{Name: ObjectName{Name: "trg"}, Body: []Statement{&DeleteStatement{TableName: "u"}}, Text: "x"}
	task := &CreateTaskStatement{Body: &SelectStatement{}}
	tree := &AST{Statements: []Statement{trg, task, &CopyIntoStatement{FromQuery: &SelectStatement{}},
		&MaterializedViewLogStatement{}, &AlterCompileStatement{}, (*CreateTriggerStatement)(nil)}}
	ReleaseStatements(tree.Statements)
	if trg.Name.Name != "" || trg.Body != nil || trg.Text != "" || task.Body != nil {
		t.Fatalf("release left fields set: %+v %+v", trg, task)
	}
	var nilNode *CreateTaskStatement
	if nilNode.SQL() != "" || nilNode.Option("X") != nil {
		t.Fatal("nil node is not empty")
	}
}

// ROWNUM is a pseudo-column marker on Identifier.
func TestPseudoColumnString(t *testing.T) {
	if PseudoColumnRownum.String() != "ROWNUM" || PseudoColumnNone.String() != "" {
		t.Fatalf("String() = %q / %q", PseudoColumnRownum.String(), PseudoColumnNone.String())
	}
}
