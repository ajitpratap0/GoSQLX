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
	"reflect"
	"strings"
	"testing"
)

// TestChildrenCoverage_VisitorContract enforces the AST's visitor contract
// using reflection: every Node type with fields typed as Node / Expression /
// Statement (or slices thereof) must surface non-nil values of those fields
// through its Children() method.
//
// Silently dropping children breaks ast.Walk and ast.Inspect — semantic
// analyzers built on the visitor pattern miss entire subtrees without any
// diagnostic. This test catches that regression for every existing and
// future Node type.
//
// Mechanics:
//  1. For each candidate type, build a zero value (addressable via *T).
//  2. Walk the struct fields; for each Node/Expression/Statement field
//     (or slice element type that implements one of those interfaces),
//     inject a unique mock node produced by mockChildNode / mockChildExpr /
//     mockChildStmt.
//  3. Call Children() and assert every injected mock appears somewhere in
//     the returned slice (pointer equality).
//
// Types in childrenCoverageAllowlist are deliberately exempted because they
// are leaf nodes, marker-only types, or cannot meaningfully expose children
// without dereferencing something the visitor shouldn't traverse (e.g. a
// raw string that merely names a column).
func TestChildrenCoverage_VisitorContract(t *testing.T) {
	for _, c := range childrenCoverageCases() {
		t.Run(c.name, func(t *testing.T) {
			// Build a fresh, addressable value of the concrete type.
			ptr := reflect.New(c.typ) // *T
			injected := injectMockChildren(t, ptr.Elem())

			if len(injected) == 0 {
				// Type has no Node/Expression/Statement-typed fields —
				// Children() returning nil is correct; nothing further
				// to verify here.
				return
			}

			// Call Children() on the value (or pointer, whichever has
			// the method set).
			got := callChildren(t, ptr)

			// Every injected mock must appear somewhere in the result.
			missing := make([]string, 0)
			for _, want := range injected {
				if !containsNode(got, want.node) {
					missing = append(missing, want.fieldPath)
				}
			}
			if len(missing) > 0 {
				t.Errorf(
					"%s.Children() dropped %d field(s) from traversal: %s\n"+
						"Children() returned %d node(s). Add the missing field(s) to Children().",
					c.name, len(missing), strings.Join(missing, ", "), len(got),
				)
			}
		})
	}
}

// TestChildrenCoverage_ZeroValueSafe verifies that every Node can safely have
// its Children() called on a zero value without panicking. Any Children()
// implementation that dereferences pointers without nil checks will panic
// here — which is exactly the bug class this suite exists to prevent.
func TestChildrenCoverage_ZeroValueSafe(t *testing.T) {
	for _, c := range childrenCoverageCases() {
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s.Children() panicked on zero value: %v", c.name, r)
				}
			}()
			ptr := reflect.New(c.typ)
			_ = callChildren(t, ptr)
		})
	}
}

// childrenCoverageCase names a Node type under test.
type childrenCoverageCase struct {
	name string
	typ  reflect.Type
}

// childrenCoverageCases enumerates every Node-implementing struct in this
// package. New Node types must be added here (or to the allowlist below)
// so that regressions cannot slip in.
func childrenCoverageCases() []childrenCoverageCase {
	return []childrenCoverageCase{
		// WITH / CTE / set operations
		{"WithClause", reflect.TypeFor[WithClause]()},
		{"CommonTableExpr", reflect.TypeFor[CommonTableExpr]()},
		{"SetOperation", reflect.TypeFor[SetOperation]()},

		// SELECT & friends
		{"SelectStatement", reflect.TypeFor[SelectStatement]()},
		{"TopClause", reflect.TypeFor[TopClause]()},
		{"FetchClause", reflect.TypeFor[FetchClause]()},
		{"ForClause", reflect.TypeFor[ForClause]()},
		{"JoinClause", reflect.TypeFor[JoinClause]()},
		{"TableReference", reflect.TypeFor[TableReference]()},
		{"WindowSpec", reflect.TypeFor[WindowSpec]()},
		{"WindowFrame", reflect.TypeFor[WindowFrame]()},
		{"WindowFrameBound", reflect.TypeFor[WindowFrameBound]()},
		{"RollupExpression", reflect.TypeFor[RollupExpression]()},
		{"CubeExpression", reflect.TypeFor[CubeExpression]()},
		{"GroupingSetsExpression", reflect.TypeFor[GroupingSetsExpression]()},

		// Expressions
		{"Identifier", reflect.TypeFor[Identifier]()},
		{"FunctionCall", reflect.TypeFor[FunctionCall]()},
		{"CaseExpression", reflect.TypeFor[CaseExpression]()},
		{"WhenClause", reflect.TypeFor[WhenClause]()},
		{"ExistsExpression", reflect.TypeFor[ExistsExpression]()},
		{"InExpression", reflect.TypeFor[InExpression]()},
		{"SubqueryExpression", reflect.TypeFor[SubqueryExpression]()},
		{"AnyExpression", reflect.TypeFor[AnyExpression]()},
		{"AllExpression", reflect.TypeFor[AllExpression]()},
		{"BetweenExpression", reflect.TypeFor[BetweenExpression]()},
		{"BinaryExpression", reflect.TypeFor[BinaryExpression]()},
		{"LiteralValue", reflect.TypeFor[LiteralValue]()},
		{"ListExpression", reflect.TypeFor[ListExpression]()},
		{"TupleExpression", reflect.TypeFor[TupleExpression]()},
		{"ArrayConstructorExpression", reflect.TypeFor[ArrayConstructorExpression]()},
		{"UnaryExpression", reflect.TypeFor[UnaryExpression]()},
		{"VariantPath", reflect.TypeFor[VariantPath]()},
		{"NamedArgument", reflect.TypeFor[NamedArgument]()},
		{"CastExpression", reflect.TypeFor[CastExpression]()},
		{"AliasedExpression", reflect.TypeFor[AliasedExpression]()},
		{"ExtractExpression", reflect.TypeFor[ExtractExpression]()},
		{"PositionExpression", reflect.TypeFor[PositionExpression]()},
		{"SubstringExpression", reflect.TypeFor[SubstringExpression]()},
		{"IntervalExpression", reflect.TypeFor[IntervalExpression]()},
		{"ArraySubscriptExpression", reflect.TypeFor[ArraySubscriptExpression]()},
		{"ArraySliceExpression", reflect.TypeFor[ArraySliceExpression]()},

		// DML
		{"InsertStatement", reflect.TypeFor[InsertStatement]()},
		{"OnConflict", reflect.TypeFor[OnConflict]()},
		{"UpsertClause", reflect.TypeFor[UpsertClause]()},
		{"Values", reflect.TypeFor[Values]()},
		{"UpdateStatement", reflect.TypeFor[UpdateStatement]()},
		{"UpdateExpression", reflect.TypeFor[UpdateExpression]()},
		{"DeleteStatement", reflect.TypeFor[DeleteStatement]()},
		{"MergeStatement", reflect.TypeFor[MergeStatement]()},
		{"MergeWhenClause", reflect.TypeFor[MergeWhenClause]()},
		{"MergeAction", reflect.TypeFor[MergeAction]()},
		{"SetClause", reflect.TypeFor[SetClause]()},
		{"ReplaceStatement", reflect.TypeFor[ReplaceStatement]()},

		// DDL
		{"CreateTableStatement", reflect.TypeFor[CreateTableStatement]()},
		{"ColumnDef", reflect.TypeFor[ColumnDef]()},
		{"ColumnConstraint", reflect.TypeFor[ColumnConstraint]()},
		{"TableConstraint", reflect.TypeFor[TableConstraint]()},
		{"ReferenceDefinition", reflect.TypeFor[ReferenceDefinition]()},
		{"PartitionBy", reflect.TypeFor[PartitionBy]()},
		{"TableOption", reflect.TypeFor[TableOption]()},
		{"PartitionDefinition", reflect.TypeFor[PartitionDefinition]()},
		{"AlterTableStatement", reflect.TypeFor[AlterTableStatement]()},
		{"AlterTableAction", reflect.TypeFor[AlterTableAction]()},
		{"CreateIndexStatement", reflect.TypeFor[CreateIndexStatement]()},
		{"IndexColumn", reflect.TypeFor[IndexColumn]()},
		{"CreateViewStatement", reflect.TypeFor[CreateViewStatement]()},
		{"CreateMaterializedViewStatement", reflect.TypeFor[CreateMaterializedViewStatement]()},
		{"RefreshMaterializedViewStatement", reflect.TypeFor[RefreshMaterializedViewStatement]()},
		{"DropStatement", reflect.TypeFor[DropStatement]()},
		{"SendStatement", reflect.TypeFor[SendStatement]()},
		{"ReceiveStatement", reflect.TypeFor[ReceiveStatement]()},
		{"SymmetricKeyStatement", reflect.TypeFor[SymmetricKeyStatement]()},
		{"WriteExpression", reflect.TypeFor[WriteExpression]()},
		{"TruncateStatement", reflect.TypeFor[TruncateStatement]()},

		// Misc statements
		{"PragmaStatement", reflect.TypeFor[PragmaStatement]()},
		{"ShowStatement", reflect.TypeFor[ShowStatement]()},
		{"DescribeStatement", reflect.TypeFor[DescribeStatement]()},
		{"UnsupportedStatement", reflect.TypeFor[UnsupportedStatement]()},

		// Temporal / Snowflake / SQL Server table-expression clauses
		{"ForSystemTimeClause", reflect.TypeFor[ForSystemTimeClause]()},
		{"TimeTravelClause", reflect.TypeFor[TimeTravelClause]()},
		{"PivotClause", reflect.TypeFor[PivotClause]()},
		{"UnpivotClause", reflect.TypeFor[UnpivotClause]()},
		{"MatchRecognizeClause", reflect.TypeFor[MatchRecognizeClause]()},
		{"PeriodDefinition", reflect.TypeFor[PeriodDefinition]()},
		{"ConnectByClause", reflect.TypeFor[ConnectByClause]()},
		{"SampleClause", reflect.TypeFor[SampleClause]()},

		// Alter operations
		{"AlterStatement", reflect.TypeFor[AlterStatement]()},
		{"AlterTableOperation", reflect.TypeFor[AlterTableOperation]()},
		{"AlterRoleOperation", reflect.TypeFor[AlterRoleOperation]()},
		{"AlterPolicyOperation", reflect.TypeFor[AlterPolicyOperation]()},
		{"AlterConnectorOperation", reflect.TypeFor[AlterConnectorOperation]()},

		// T-SQL procedural statements and expression-kind clauses
		{"BlockStatement", reflect.TypeFor[BlockStatement]()},
		{"TryCatchStatement", reflect.TypeFor[TryCatchStatement]()},
		{"UtilityStatement", reflect.TypeFor[UtilityStatement]()},
		{"RoutineBody", reflect.TypeFor[RoutineBody]()},
		{"ProcedureStatement", reflect.TypeFor[ProcedureStatement]()},
		{"ProcedurePart", reflect.TypeFor[ProcedurePart]()},
		{"IfStatement", reflect.TypeFor[IfStatement]()},
		{"WhileStatement", reflect.TypeFor[WhileStatement]()},
		{"DeclareStatement", reflect.TypeFor[DeclareStatement]()},
		{"SetVariableStatement", reflect.TypeFor[SetVariableStatement]()},
		{"PrintStatement", reflect.TypeFor[PrintStatement]()},
		{"ReturnStatement", reflect.TypeFor[ReturnStatement]()},
		{"ThrowStatement", reflect.TypeFor[ThrowStatement]()},
		{"RaiserrorStatement", reflect.TypeFor[RaiserrorStatement]()},
		{"WaitForStatement", reflect.TypeFor[WaitForStatement]()},
		{"ExecStatement", reflect.TypeFor[ExecStatement]()},
		{"CursorOpStatement", reflect.TypeFor[CursorOpStatement]()},
		{"BreakStatement", reflect.TypeFor[BreakStatement]()},
		{"ContinueStatement", reflect.TypeFor[ContinueStatement]()},
		{"GotoStatement", reflect.TypeFor[GotoStatement]()},
		{"LabelStatement", reflect.TypeFor[LabelStatement]()},
		{"CreateRoutineStatement", reflect.TypeFor[CreateRoutineStatement]()},
		{"IfBranch", reflect.TypeFor[IfBranch]()},
		{"VariableDecl", reflect.TypeFor[VariableDecl]()},
		{"CursorDecl", reflect.TypeFor[CursorDecl]()},
		{"ExecArg", reflect.TypeFor[ExecArg]()},
		{"RoutineParam", reflect.TypeFor[RoutineParam]()},

		// Legacy DML duplicates in dml.go — still Node-implementing.
		{"Select", reflect.TypeFor[Select]()},
		{"Insert", reflect.TypeFor[Insert]()},
		{"Delete", reflect.TypeFor[Delete]()},
		{"Update", reflect.TypeFor[Update]()},
	}
}

// childrenCoverageAllowlist contains types that implement Node but are
// exempted from the Children() visitor-contract check because they have
// no Node-typed fields at all, or only carry raw strings / enums that
// the visitor intentionally does not descend into.
//
// Each exemption must have a justification comment; add new entries only
// when the type truly cannot produce children.
//
//lint:ignore U1000 // used for documentation reference
var childrenCoverageAllowlist = map[string]string{
	// Leaf / atomic value types — stored fields are strings / numbers /
	// raw tokens, not AST subtrees.
	"IntervalExpression": "value is a raw string, not an Expression",
	"LiteralValue":       "leaf: primitive Go value",
	"Identifier":         "leaf: column/table name as string",
	"Value":              "leaf: raw value",
	"Ident":              "leaf: identifier wrapper",
	"Query":              "leaf: raw SQL text, not a parsed subtree",
	"CommentDef":         "leaf: raw comment text",
	"ObjectName":         "leaf: qualified-name string",

	// Marker enum types wrapped as Node for traversal convenience.
	"AlterColumnOperation": "enum-only, no child nodes",
	"TriggerObject":        "enum-only, no child nodes",
	"TriggerPeriod":        "enum-only, no child nodes",

	// Statements whose entire payload is raw strings / flags.
	"DropStatement":                    "object names are strings, not AST",
	"TruncateStatement":                "table names are strings, not AST",
	"PragmaStatement":                  "name/arg/value are strings",
	"ShowStatement":                    "object name is a string",
	"DescribeStatement":                "table name is a string",
	"UnsupportedStatement":             "raw SQL kept verbatim",
	"RefreshMaterializedViewStatement": "only flags and a name",

	// Clauses whose payload is strings / flags / pointers to non-nodes.
	"FetchClause":         "offset/fetch counts are *int64",
	"ForClause":           "lock type and table names are strings",
	"UnpivotClause":       "all fields are strings",
	"SampleClause":        "sampling ratio stored as string",
	"ReferenceDefinition": "referenced columns are strings",
	"TableOption":         "key=value strings",
	"IndexColumn":         "column name is a string",

	// Alter connector — config map, no AST children.
	"AlterConnectorOperation": "properties are a string map",
}

// injectedChild records a mock node we placed into a field during setup.
type injectedChild struct {
	node      Node
	fieldPath string
}

// injectMockChildren walks the struct's Node/Expression/Statement fields
// (including single-level slices thereof) and assigns unique mock nodes,
// returning the full list so the caller can assert on each.
//
// Only fields whose declared type is the Node, Expression, or Statement
// interface (or a slice of one) are mockable — concrete-typed fields like
// *CommonTableExpr cannot accept a bare sentinel. Those concrete fields are
// exercised transitively when we run the reflection test on their own
// containing types.
func injectMockChildren(t *testing.T, val reflect.Value) []injectedChild {
	t.Helper()

	var injected []injectedChild
	typ := val.Type()
	for i := 0; i < val.NumField(); i++ {
		f := val.Field(i)
		ft := typ.Field(i)
		if !f.CanSet() {
			continue
		}

		// Only interface-typed fields can receive a sentinel mock node.
		if ft.Type.Kind() == reflect.Interface {
			switch {
			case ft.Type == statementInterface:
				mock := newCovMockStmt(ft.Name)
				f.Set(reflect.ValueOf(mock))
				injected = append(injected, injectedChild{node: mock, fieldPath: ft.Name})
			case ft.Type == expressionIface:
				mock := newCovMockExpr(ft.Name)
				f.Set(reflect.ValueOf(mock))
				injected = append(injected, injectedChild{node: mock, fieldPath: ft.Name})
			case ft.Type == nodeInterface:
				mock := newCovMockNode(ft.Name)
				f.Set(reflect.ValueOf(mock))
				injected = append(injected, injectedChild{node: mock, fieldPath: ft.Name})
			case ft.Type.Implements(nodeInterface):
				// A custom interface (e.g. AlterOperation) that embeds Node —
				// inject based on which marker it additionally requires.
				switch {
				case ft.Type.Implements(statementInterface):
					mock := newCovMockStmt(ft.Name)
					if reflect.TypeOf(mock).Implements(ft.Type) {
						f.Set(reflect.ValueOf(mock))
						injected = append(injected, injectedChild{node: mock, fieldPath: ft.Name})
					}
				case ft.Type.Implements(expressionIface):
					mock := newCovMockExpr(ft.Name)
					if reflect.TypeOf(mock).Implements(ft.Type) {
						f.Set(reflect.ValueOf(mock))
						injected = append(injected, injectedChild{node: mock, fieldPath: ft.Name})
					}
				}
			}
			continue
		}

		if ft.Type.Kind() == reflect.Slice {
			elem := ft.Type.Elem()
			if elem.Kind() != reflect.Interface {
				continue
			}
			switch {
			case elem == statementInterface:
				m := newCovMockStmt(ft.Name + "[0]")
				slice := reflect.MakeSlice(ft.Type, 1, 1)
				slice.Index(0).Set(reflect.ValueOf(m))
				f.Set(slice)
				injected = append(injected, injectedChild{node: m, fieldPath: ft.Name + "[0]"})
			case elem == expressionIface:
				m := newCovMockExpr(ft.Name + "[0]")
				slice := reflect.MakeSlice(ft.Type, 1, 1)
				slice.Index(0).Set(reflect.ValueOf(m))
				f.Set(slice)
				injected = append(injected, injectedChild{node: m, fieldPath: ft.Name + "[0]"})
			case elem == nodeInterface:
				m := newCovMockNode(ft.Name + "[0]")
				slice := reflect.MakeSlice(ft.Type, 1, 1)
				slice.Index(0).Set(reflect.ValueOf(m))
				f.Set(slice)
				injected = append(injected, injectedChild{node: m, fieldPath: ft.Name + "[0]"})
			}
		}
	}
	return injected
}

// callChildren invokes Children() on either *T or T (whichever has the
// method). Returns the resulting []Node.
func callChildren(t *testing.T, ptr reflect.Value) []Node {
	t.Helper()

	// Try pointer receiver first.
	if m := ptr.MethodByName("Children"); m.IsValid() {
		out := m.Call(nil)
		return out[0].Interface().([]Node)
	}

	// Try value receiver.
	if m := ptr.Elem().MethodByName("Children"); m.IsValid() {
		out := m.Call(nil)
		return out[0].Interface().([]Node)
	}

	t.Fatalf("type %s has no Children() method", ptr.Elem().Type().Name())
	return nil
}

// containsNode returns true if want is present in got (pointer-identity for
// pointer nodes, reflect.DeepEqual fallback for value nodes).
func containsNode(got []Node, want Node) bool {
	for _, g := range got {
		if g == nil {
			continue
		}
		if g == want {
			return true
		}
		// Value-receiver children may be copies of the injected value.
		if reflect.DeepEqual(g, want) {
			return true
		}
	}
	return false
}

// ---- Interface checks -------------------------------------------------------

var (
	nodeInterface      = reflect.TypeFor[Node]()
	expressionIface    = reflect.TypeFor[Expression]()
	statementInterface = reflect.TypeFor[Statement]()
)

//lint:ignore U1000 // helper for future use
func implementsNode(t reflect.Type) bool { return t != nodeInterface && t.Implements(nodeInterface) }

//lint:ignore U1000 // helper for future use
func implementsExpression(t reflect.Type) bool { return t.Implements(expressionIface) }

//lint:ignore U1000 // helper for future use
func implementsStatement(t reflect.Type) bool { return t.Implements(statementInterface) }

// ---- Mock nodes -------------------------------------------------------------

// covMockExpr is an Expression-implementing sentinel used to verify that a
// Node's Children() surfaces its configured field.
type covMockExpr struct{ tag string }

func (*covMockExpr) expressionNode()         {}
func (m *covMockExpr) TokenLiteral() string  { return m.tag }
func (*covMockExpr) Children() []Node        { return nil }
func newCovMockExpr(tag string) *covMockExpr { return &covMockExpr{tag: "mock-expr:" + tag} }

// covMockStmt is a Statement-implementing sentinel.
type covMockStmt struct{ tag string }

func (*covMockStmt) statementNode()          {}
func (m *covMockStmt) TokenLiteral() string  { return m.tag }
func (*covMockStmt) Children() []Node        { return nil }
func newCovMockStmt(tag string) *covMockStmt { return &covMockStmt{tag: "mock-stmt:" + tag} }

// covMockNode is a bare Node-implementing sentinel (no Statement / Expression
// marker). Used for fields typed as the Node interface directly.
type covMockNode struct{ tag string }

func (m *covMockNode) TokenLiteral() string  { return m.tag }
func (*covMockNode) Children() []Node        { return nil }
func newCovMockNode(tag string) *covMockNode { return &covMockNode{tag: "mock-node:" + tag} }

// Concrete child pointers cannot receive the generic mock sentinels above.
// Pin their immediate visitor edges separately from the clause registrations.
func TestChildrenCoverage_TSQLConcreteChildren(t *testing.T) {
	branch := &IfBranch{}
	variable := &VariableDecl{}
	cursor := &CursorDecl{}
	arg := &ExecArg{}
	dynamicArg := &ExecArg{}
	param := &RoutineParam{}
	exec := &ExecStatement{}
	tests := []struct {
		name string
		node Node
		want []Node
	}{
		{"IfStatement", &IfStatement{Branches: []*IfBranch{nil, branch}}, []Node{branch}},
		{"DeclareStatement_variables", &DeclareStatement{Vars: []*VariableDecl{nil, variable}}, []Node{variable}},
		{"DeclareStatement_cursor", &DeclareStatement{Cursor: cursor}, []Node{cursor}},
		{"SetVariableStatement", &SetVariableStatement{Cursor: cursor}, []Node{cursor}},
		{"ExecStatement", &ExecStatement{Args: []*ExecArg{nil, arg}, DynamicArgs: []*ExecArg{nil, dynamicArg}}, []Node{arg, dynamicArg}},
		{"CreateRoutineStatement", &CreateRoutineStatement{Params: []*RoutineParam{nil, param}}, []Node{param}},
		{"InsertStatement_exec", &InsertStatement{Extras: &InsertDialectFields{Exec: exec}}, []Node{exec}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.node.Children(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Children() = %#v, want %#v", got, tt.want)
			}
		})
	}
}
