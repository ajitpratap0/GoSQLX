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

func (*BlockStatement) statementNode()        {}
func (n BlockStatement) TokenLiteral() string { return "BEGIN" }
func (n BlockStatement) Children() []Node {
	var nodes []Node
	for _, child := range n.Body {
		nodes = appendTSQLChild(nodes, child)
	}
	return nodes
}

func (*TryCatchStatement) statementNode()        {}
func (n TryCatchStatement) TokenLiteral() string { return "BEGIN TRY" }
func (n TryCatchStatement) Children() []Node {
	var nodes []Node
	for _, child := range n.Try {
		nodes = appendTSQLChild(nodes, child)
	}
	for _, child := range n.Catch {
		nodes = appendTSQLChild(nodes, child)
	}
	return nodes
}

func (*IfStatement) statementNode()        {}
func (n IfStatement) TokenLiteral() string { return "IF" }
func (n IfStatement) Children() []Node {
	var nodes []Node
	for _, child := range n.Branches {
		nodes = appendTSQLChild(nodes, child)
	}
	nodes = appendTSQLChild(nodes, n.Else)
	return nodes
}

func (*WhileStatement) statementNode()        {}
func (n WhileStatement) TokenLiteral() string { return "WHILE" }
func (n WhileStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Condition)
	nodes = appendTSQLChild(nodes, n.Body)
	return nodes
}

func (*DeclareStatement) statementNode()        {}
func (n DeclareStatement) TokenLiteral() string { return "DECLARE" }
func (n DeclareStatement) Children() []Node {
	var nodes []Node
	for _, child := range n.Vars {
		nodes = appendTSQLChild(nodes, child)
	}
	nodes = appendTSQLChild(nodes, n.Cursor)
	return nodes
}

func (*SetVariableStatement) statementNode()        {}
func (n SetVariableStatement) TokenLiteral() string { return "SET" }
func (n SetVariableStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Value)
	nodes = appendTSQLChild(nodes, n.Cursor)
	return nodes
}

func (*PrintStatement) statementNode()        {}
func (n PrintStatement) TokenLiteral() string { return "PRINT" }
func (n PrintStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Message)
	return nodes
}

func (*ReturnStatement) statementNode()        {}
func (n ReturnStatement) TokenLiteral() string { return "RETURN" }
func (n ReturnStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Value)
	nodes = appendTSQLChild(nodes, n.Query)
	return nodes
}

func (*ThrowStatement) statementNode()        {}
func (n ThrowStatement) TokenLiteral() string { return "THROW" }
func (n ThrowStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Number)
	nodes = appendTSQLChild(nodes, n.Message)
	nodes = appendTSQLChild(nodes, n.State)
	return nodes
}

func (*RaiserrorStatement) statementNode()        {}
func (n RaiserrorStatement) TokenLiteral() string { return "RAISERROR" }
func (n RaiserrorStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Message)
	nodes = appendTSQLChild(nodes, n.Severity)
	nodes = appendTSQLChild(nodes, n.State)
	for _, child := range n.Args {
		nodes = appendTSQLChild(nodes, child)
	}
	return nodes
}

func (*WaitForStatement) statementNode()        {}
func (n WaitForStatement) TokenLiteral() string { return "WAITFOR" }
func (n WaitForStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Value)
	return nodes
}

func (*ExecStatement) statementNode()        {}
func (n ExecStatement) TokenLiteral() string { return tsqlKeyword(n.Keyword, "EXEC") }

// Children includes the module name when present, followed by arguments.
// Walk and Inspect visit the stored name in place via childrenInPlace.
func (n ExecStatement) Children() []Node { return n.childrenInPlace() }

func (n *ExecStatement) childrenInPlace() []Node {
	var nodes []Node
	if n.Module.Name != "" {
		nodes = append(nodes, &n.Module)
	}
	for _, child := range n.Args {
		nodes = appendTSQLChild(nodes, child)
	}
	for _, child := range n.Dynamic {
		nodes = appendTSQLChild(nodes, child)
	}
	for _, child := range n.DynamicArgs {
		nodes = appendTSQLChild(nodes, child)
	}
	return nodes
}

func (*CursorOpStatement) statementNode()        {}
func (n CursorOpStatement) TokenLiteral() string { return n.Op }
func (n CursorOpStatement) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Offset)
	return nodes
}

func (*BreakStatement) statementNode()        {}
func (n BreakStatement) TokenLiteral() string { return tsqlKeyword(n.Keyword, "BREAK") }
func (n BreakStatement) Children() []Node     { return nil }

func (*ContinueStatement) statementNode()        {}
func (n ContinueStatement) TokenLiteral() string { return tsqlKeyword(n.Keyword, "CONTINUE") }
func (n ContinueStatement) Children() []Node     { return nil }

func (*GotoStatement) statementNode()        {}
func (n GotoStatement) TokenLiteral() string { return "GOTO" }
func (n GotoStatement) Children() []Node     { return nil }

func (*LabelStatement) statementNode()        {}
func (n LabelStatement) TokenLiteral() string { return n.Name }
func (n LabelStatement) Children() []Node     { return nil }

func (*CreateRoutineStatement) statementNode()        {}
func (n CreateRoutineStatement) TokenLiteral() string { return tsqlRoutineKind(n) }

// Children includes the routine name, parameters, and body statements.
// Walk and Inspect visit the stored name in place via childrenInPlace.
func (n CreateRoutineStatement) Children() []Node { return n.childrenInPlace() }

func (n *CreateRoutineStatement) childrenInPlace() []Node {
	var nodes []Node
	if n.Name.Name != "" {
		nodes = append(nodes, &n.Name)
	}
	for _, child := range n.Params {
		nodes = appendTSQLChild(nodes, child)
	}
	if b := n.BigQuery; b != nil {
		nodes = appendTSQLChild(nodes, b.RemoteConnection)
		nodes = appendTableOptionChildren(nodes, b.Options)
		nodes = appendTSQLChild(nodes, b.Expression)
	}
	for _, child := range n.Body {
		nodes = appendTSQLChild(nodes, child)
	}
	return nodes
}

func (*IfBranch) expressionNode()       {}
func (n IfBranch) TokenLiteral() string { return "IF" }
func (n IfBranch) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Condition)
	nodes = appendTSQLChild(nodes, n.Then)
	return nodes
}

func (*VariableDecl) expressionNode()       {}
func (n VariableDecl) TokenLiteral() string { return n.Name }
func (n VariableDecl) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Default)
	return nodes
}

func (*CursorDecl) expressionNode()       {}
func (n CursorDecl) TokenLiteral() string { return n.Name }
func (n CursorDecl) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Query)
	return nodes
}

func (*ExecArg) expressionNode()       {}
func (n ExecArg) TokenLiteral() string { return n.Name }
func (n ExecArg) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Value)
	return nodes
}

func (*RoutineParam) expressionNode()       {}
func (n RoutineParam) TokenLiteral() string { return n.Name }
func (n RoutineParam) Children() []Node {
	var nodes []Node
	nodes = appendTSQLChild(nodes, n.Default)
	return nodes
}
