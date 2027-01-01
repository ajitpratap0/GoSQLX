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

// releaseTSQLNode releases descendants of the unpooled procedural nodes.
// Links are cleared before visiting children so a repeated release is harmless.
// If branches are siblings in Children, so an ELSE IF chain adds no call depth.
// Existing statements and expressions keep their established pooling policy.
func releaseTSQLNode(node Node, mode releaseMode) {
	if tsqlNilNode(node) {
		return
	}
	var children []Node
	switch s := node.(type) {
	case *BlockStatement:
		children = s.Children()
		*s = BlockStatement{}
	case *TryCatchStatement:
		children = s.Children()
		*s = TryCatchStatement{}
	case *IfStatement:
		children = s.Children()
		*s = IfStatement{}
	case *WhileStatement:
		children = s.Children()
		*s = WhileStatement{}
	case *DeclareStatement:
		children = s.Children()
		*s = DeclareStatement{}
	case *SetVariableStatement:
		children = s.Children()
		*s = SetVariableStatement{}
	case *PrintStatement:
		children = s.Children()
		*s = PrintStatement{}
	case *ReturnStatement:
		children = s.Children()
		*s = ReturnStatement{}
	case *ThrowStatement:
		children = s.Children()
		*s = ThrowStatement{}
	case *RaiserrorStatement:
		children = s.Children()
		*s = RaiserrorStatement{}
	case *WaitForStatement:
		children = s.Children()
		*s = WaitForStatement{}
	case *ExecStatement:
		children = s.Children()
		*s = ExecStatement{}
	case *CursorOpStatement:
		children = s.Children()
		*s = CursorOpStatement{}
	case *BreakStatement:
		children = s.Children()
		*s = BreakStatement{}
	case *ContinueStatement:
		children = s.Children()
		*s = ContinueStatement{}
	case *GotoStatement:
		children = s.Children()
		*s = GotoStatement{}
	case *LabelStatement:
		children = s.Children()
		*s = LabelStatement{}
	case *CreateRoutineStatement:
		if b := s.BigQuery; b != nil {
			resetTableOptions(b.Options, mode)
			b.Options = nil
		}
		children = s.Children()
		*s = CreateRoutineStatement{}
	case *IfBranch:
		children = s.Children()
		*s = IfBranch{}
	case *VariableDecl:
		children = s.Children()
		*s = VariableDecl{}
	case *CursorDecl:
		children = s.Children()
		*s = CursorDecl{}
	case *ExecArg:
		children = s.Children()
		*s = ExecArg{}
	case *RoutineParam:
		children = s.Children()
		*s = RoutineParam{}
	default:
		if stmt, ok := node.(Statement); ok {
			releaseStatement(stmt, mode)
		} else if expr, ok := node.(Expression); ok {
			releaseExpression(expr, mode)
		}
		return
	}
	for _, child := range children {
		releaseTSQLNode(child, mode)
	}
}
