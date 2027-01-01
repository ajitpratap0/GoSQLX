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
	"fmt"
	"reflect"
	"testing"
)

// appendChildrenHandled lists the types appendChildren handles with its own
// case instead of falling back to childrenOf. Their child pointers must be
// the very pointers childrenOf returns (in-place semantics, #557, #617).
var appendChildrenHandled = []reflect.Type{
	reflect.TypeFor[Identifier](), reflect.TypeFor[LiteralValue](), reflect.TypeFor[UtilityStatement](),
	reflect.TypeFor[AST](), reflect.TypeFor[SelectStatement](), reflect.TypeFor[FunctionCall](),
	reflect.TypeFor[BinaryExpression](), reflect.TypeFor[TableReference](), reflect.TypeFor[AliasedExpression](),
	reflect.TypeFor[OrderByExpression](), reflect.TypeFor[JoinClause](), reflect.TypeFor[WindowSpec](),
	reflect.TypeFor[WindowFrame](), reflect.TypeFor[WindowFrameBound](), reflect.TypeFor[WithClause](),
	reflect.TypeFor[CommonTableExpr](), reflect.TypeFor[SetOperation](), reflect.TypeFor[ParenthesizedExpression](),
	reflect.TypeFor[CaseExpression](), reflect.TypeFor[WhenClause](), reflect.TypeFor[InExpression](),
	reflect.TypeFor[BetweenExpression](), reflect.TypeFor[UnaryExpression](), reflect.TypeFor[CastExpression](),
	reflect.TypeFor[IntervalExpression](), reflect.TypeFor[KeywordArgument](), reflect.TypeFor[SubqueryExpression](),
	reflect.TypeFor[ExistsExpression](), reflect.TypeFor[TupleExpression](), reflect.TypeFor[ListExpression](),
	reflect.TypeFor[UpdateExpression](), reflect.TypeFor[ColumnDef](), reflect.TypeFor[InsertStatement](),
	reflect.TypeFor[UpdateStatement](), reflect.TypeFor[DeleteStatement](), reflect.TypeFor[Insert](),
	reflect.TypeFor[Update](), reflect.TypeFor[Delete](),
	reflect.TypeFor[BlockStatement](), reflect.TypeFor[TryCatchStatement](), reflect.TypeFor[IfStatement](),
	reflect.TypeFor[IfBranch](), reflect.TypeFor[WhileStatement](),
	reflect.TypeFor[DeclareStatement](), reflect.TypeFor[VariableDecl](), reflect.TypeFor[SetVariableStatement](),
	reflect.TypeFor[PrintStatement](), reflect.TypeFor[ThrowStatement](), reflect.TypeFor[RaiserrorStatement](),
	reflect.TypeFor[WaitForStatement](), reflect.TypeFor[ExplainStatement](),
	reflect.TypeFor[CopyIntoStatement](), reflect.TypeFor[SnowflakeShowTablesStatement](),
	reflect.TypeFor[JSONTable](), reflect.TypeFor[JSONTableColumn](), reflect.TypeFor[JSONBehavior](),
	reflect.TypeFor[ExecStatement](), reflect.TypeFor[ExecArg](),
}

// appendChildrenCases is every Node type of the children coverage registry
// plus the handled types (some, such as AST, are not in the registry).
func appendChildrenCases() []reflect.Type {
	seen := map[reflect.Type]bool{}
	var out []reflect.Type
	for _, c := range childrenCoverageCases() {
		if !seen[c.typ] {
			seen[c.typ] = true
			out = append(out, c.typ)
		}
	}
	for _, typ := range appendChildrenHandled {
		if !seen[typ] {
			seen[typ] = true
			out = append(out, typ)
		}
	}
	return out
}

// deepFiller populates a struct so that every child-bearing field, including
// those reached through pointers to helper structs (Extras, Modifiers,
// ArrayJoin, ...), slices of value structs and nested slices, holds a
// distinct node. Interface slices get a nil element between two mocks so that
// nil handling is compared too.
type deepFiller struct {
	n        int
	maxDepth int
}

func (f *deepFiller) tag() string { f.n++; return fmt.Sprintf("m%d", f.n) }

// mockFor returns a fresh mock node assignable to typ, or an invalid Value.
func (f *deepFiller) mockFor(typ reflect.Type) reflect.Value {
	for _, m := range []any{newCovMockExpr(f.tag()), newCovMockStmt(f.tag()), newCovMockNode(f.tag())} {
		v := reflect.ValueOf(m)
		if v.Type().AssignableTo(typ) {
			return v
		}
	}
	return reflect.Value{}
}

func (f *deepFiller) fillStruct(v reflect.Value, depth int) {
	if depth > f.maxDepth {
		return
	}
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		if !field.CanSet() {
			continue
		}
		f.fillValue(field, depth)
	}
}

func (f *deepFiller) fillValue(field reflect.Value, depth int) {
	typ := field.Type()
	switch typ.Kind() {
	case reflect.Interface:
		if m := f.mockFor(typ); m.IsValid() {
			field.Set(m)
		}
	case reflect.Pointer:
		if typ.Elem().Kind() == reflect.Struct && depth < f.maxDepth {
			p := reflect.New(typ.Elem())
			f.fillStruct(p.Elem(), depth+1)
			field.Set(p)
		}
	case reflect.Struct:
		f.fillStruct(field, depth+1)
	case reflect.Slice:
		elem := typ.Elem()
		switch elem.Kind() {
		case reflect.Interface:
			if !f.mockFor(elem).IsValid() {
				return
			}
			s := reflect.MakeSlice(typ, 3, 3)
			s.Index(0).Set(f.mockFor(elem))
			s.Index(2).Set(f.mockFor(elem))
			field.Set(s)
		case reflect.Struct, reflect.Pointer, reflect.Slice:
			if depth >= f.maxDepth {
				return
			}
			s := reflect.MakeSlice(typ, 2, 2)
			for i := 0; i < 2; i++ {
				// The second pointer element stays nil.
				if elem.Kind() == reflect.Pointer && i == 1 {
					continue
				}
				f.fillValue(s.Index(i), depth+1)
			}
			field.Set(s)
		}
	}
}

// sameChild reports whether got is the child want: the same pointer for
// pointer nodes whose childrenOf result is stable across calls, and a
// deep-equal copy when childrenOf itself returns a fresh copy per call.
func sameChild(want, again, got Node) bool {
	if want == nil || got == nil {
		return want == nil && got == nil
	}
	wv, gv := reflect.ValueOf(want), reflect.ValueOf(got)
	if wv.Type() != gv.Type() {
		return false
	}
	if wv.Kind() == reflect.Pointer {
		if wv.Pointer() == gv.Pointer() {
			return true
		}
		if reflect.ValueOf(again).Pointer() == wv.Pointer() {
			return false // childrenOf is stable here, so identity is required
		}
	}
	return reflect.DeepEqual(want, got)
}

// checkAppendChildren compares appendChildren with childrenOf for n, both on
// an empty buffer and appended after an existing prefix.
func checkAppendChildren(t *testing.T, name string, n Node, handled bool) {
	t.Helper()
	want := childrenOf(n)
	again := childrenOf(n)
	prefix := []Node{newCovMockNode("prefix")}
	for _, dst := range [][]Node{nil, prefix} {
		got := appendChildren(dst, n)
		if len(dst) > 0 {
			if len(got) == 0 || got[0] != dst[0] {
				t.Fatalf("%s: appendChildren did not keep the existing prefix", name)
			}
			got = got[len(dst):]
		}
		if len(got) != len(want) {
			t.Fatalf("%s: appendChildren returned %d children, childrenOf %d\n got: %v\nwant: %v", name, len(got), len(want), got, want)
		}
		for i := range want {
			if !sameChild(want[i], again[i], got[i]) {
				t.Fatalf("%s: child %d differs: got %T %v, want %T %v", name, i, got[i], got[i], want[i], want[i])
			}
			if handled && want[i] != nil && reflect.ValueOf(want[i]).Kind() == reflect.Pointer &&
				reflect.ValueOf(want[i]).Pointer() != reflect.ValueOf(got[i]).Pointer() {
				t.Fatalf("%s: child %d of a handled type is not the in-place pointer childrenOf returns", name, i)
			}
		}
	}
}

func TestAppendChildren_TSQLControlFlow(t *testing.T) {
	var absentStmt *PrintStatement
	var absentExpr *Identifier
	cond := &Identifier{Name: "@ready"}
	first := &PrintStatement{Message: cond}
	second := &BreakStatement{}
	branch := &IfBranch{Condition: cond, Then: first}
	other := &IfBranch{Condition: absentExpr, Then: second}

	for _, node := range []Node{
		&BlockStatement{Body: []Statement{first, nil, absentStmt, second}},
		&TryCatchStatement{Try: []Statement{absentStmt, first}, Catch: []Statement{nil, second}},
		&IfStatement{Branches: []*IfBranch{branch, nil, other}, Else: second},
		branch,
		&WhileStatement{Condition: cond, Body: first},
	} {
		checkAppendChildren(t, node.TokenLiteral(), node, true)
		buf := make([]Node, 1, 8)
		buf[0] = cond
		if allocs := testing.AllocsPerRun(100, func() { _ = appendChildren(buf, node) }); allocs != 0 {
			t.Errorf("appendChildren(%T) with spare capacity allocated %g times, want 0", node, allocs)
		}
	}
	checkAppendChildren(t, "typed nil condition", other, true)
	checkAppendChildren(t, "typed nil else", &IfStatement{Branches: []*IfBranch{branch}, Else: absentStmt}, true)
	checkAppendChildren(t, "typed nil body", &WhileStatement{Condition: cond, Body: absentStmt}, true)
}

func TestAppendChildren_TSQLLeaves(t *testing.T) {
	var absent *Identifier
	value := &Identifier{Name: "@value"}
	message := &LiteralValue{Value: "message"}
	severity := &LiteralValue{Value: 16}
	state := &LiteralValue{Value: 1}
	decl := &VariableDecl{Name: "@n", Default: value}
	cursor := &CursorDecl{Name: "c"}

	// Populate both forms of DECLARE and SET to check the cursor comes last.
	for _, node := range []Node{
		&DeclareStatement{Vars: []*VariableDecl{decl, nil, {Name: "@m"}}, Cursor: cursor},
		decl,
		&SetVariableStatement{Value: value, Cursor: cursor},
		&PrintStatement{Message: message},
		&ThrowStatement{Number: value, Message: message, State: state},
		&RaiserrorStatement{Message: message, Severity: severity, State: state,
			Args: []Expression{value, nil, absent, &LiteralValue{Value: 2}}},
		&WaitForStatement{Value: value},
	} {
		checkAppendChildren(t, node.TokenLiteral(), node, true)
		buf := make([]Node, 0, 8)
		if allocs := testing.AllocsPerRun(100, func() { _ = appendChildren(buf, node) }); allocs != 0 {
			t.Errorf("appendChildren(%T) with spare capacity allocated %g times, want 0", node, allocs)
		}
	}
	checkAppendChildren(t, "typed nil default", &VariableDecl{Default: absent}, true)
	checkAppendChildren(t, "partial throw", &ThrowStatement{Number: absent, State: state}, true)
}

func TestAppendChildren_Exec(t *testing.T) {
	arg := &ExecArg{Name: "@id", Value: &LiteralValue{Value: 1}}
	var absent *Identifier
	// Populate both forms to check the full childrenInPlace order, including
	// the stored module pointer and nil entries in each child list.
	stmt := &ExecStatement{
		Module:      ObjectName{Name: "dbo.p"},
		Args:        []*ExecArg{nil, arg, {Default: true}},
		Dynamic:     []Expression{nil, &Identifier{Name: "@sql"}, absent},
		DynamicArgs: []*ExecArg{{Value: &Identifier{Name: "@x"}}, nil},
	}
	checkAppendChildren(t, "unnamed", &ExecStatement{Dynamic: stmt.Dynamic}, true)
	checkAppendChildren(t, "typed nil", &ExecArg{Value: absent}, true)
	for _, node := range []Node{stmt, arg} {
		checkAppendChildren(t, node.TokenLiteral(), node, true)
		buf := make([]Node, 0, 8)
		if allocs := testing.AllocsPerRun(100, func() { _ = appendChildren(buf, node) }); allocs != 0 {
			t.Errorf("appendChildren(%T) with spare capacity allocated %g times, want 0", node, allocs)
		}
	}
}

// TestAppendChildren_MatchesChildrenOf checks that appendChildren yields the
// children of childrenOf, element by element and with pointer identity, for
// every Node type: on the zero value, with each child field set to a mock,
// and with deep fixtures that also populate helper structs, value-struct
// slices and nil slice elements.
func TestAppendChildren_MatchesChildrenOf(t *testing.T) {
	handled := map[reflect.Type]bool{}
	for _, typ := range appendChildrenHandled {
		handled[typ] = true
	}
	for _, typ := range appendChildrenCases() {
		t.Run(typ.Name(), func(t *testing.T) {
			// Zero value.
			zero := reflect.New(typ)
			node, ok := zero.Interface().(Node)
			if !ok {
				t.Fatalf("*%s does not implement Node", typ.Name())
			}
			checkAppendChildren(t, typ.Name()+"/zero", node, handled[typ])

			// Shallow mocks, as in the children coverage test.
			shallow := reflect.New(typ)
			injectMockChildren(t, shallow.Elem())
			node, _ = shallow.Interface().(Node)
			checkAppendChildren(t, typ.Name()+"/shallow", node, handled[typ])

			// Deep fixtures at increasing depth.
			for depth := 1; depth <= 3; depth++ {
				deep := reflect.New(typ)
				(&deepFiller{maxDepth: depth}).fillStruct(deep.Elem(), 0)
				node, _ = deep.Interface().(Node)
				checkAppendChildren(t, fmt.Sprintf("%s/deep%d", typ.Name(), depth), node, handled[typ])
			}
		})
	}
}

// TestAppendChildren_HandledTypesCovered fails when a type handled by
// appendChildren is missing from the fixtures above, so a new case cannot be
// added without the parity check.
func TestAppendChildren_HandledTypesCovered(t *testing.T) {
	all := map[reflect.Type]bool{}
	for _, typ := range appendChildrenCases() {
		all[typ] = true
	}
	for _, typ := range appendChildrenHandled {
		if !all[typ] {
			t.Errorf("%s is handled by appendChildren but not checked", typ.Name())
		}
	}
	// A handled type appends into the caller's buffer: with its child fields
	// set it must not allocate the way the childrenOf fallback does.
	for _, typ := range appendChildrenHandled {
		v := reflect.New(typ)
		injectMockChildren(t, v.Elem())
		node, ok := v.Interface().(Node)
		if !ok {
			t.Fatalf("*%s does not implement Node", typ.Name())
		}
		buf := make([]Node, 0, 64)
		if allocs := testing.AllocsPerRun(10, func() { _ = appendChildren(buf[:0], node) }); allocs != 0 {
			t.Errorf("appendChildren(%s) allocates %.0f times, want 0", typ.Name(), allocs)
		}
	}
}
