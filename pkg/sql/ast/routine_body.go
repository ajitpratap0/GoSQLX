// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// RoutineBody is the analysis tree of a verbatim statement. Names holds
// the names visible throughout the body. Package declarations and
// initialization surround the member routines in Statements.
type RoutineBody struct {
	Language       string
	Names          []string
	Declarations   *ProcedurePart `json:"Declarations,omitempty"`
	Statements     []Statement
	Initialization *ProcedurePart `json:"Initialization,omitempty"`
}

// ProcedureStatement is a procedural construct within a RoutineBody.
// Names are local bindings, Exprs the operands, and Query the statement
// associated with a cursor. Text remains the source for SQL even after edits.
type ProcedureStatement struct {
	StmtSpan
	Kind, Label, Text string
	Names             []string
	Exprs             []Expression
	Query             Statement
	Parts             []ProcedurePart
}

// ProcedurePart is a branch or section, including its optional condition.
type ProcedurePart struct {
	Word       string
	Condition  Expression
	Statements []Statement
	Pos        models.Location
}

func (RoutineBody) TokenLiteral() string { return "BODY" }
func (b RoutineBody) Children() []Node {
	nodes := appendTSQLChild(nil, b.Declarations)
	nodes = procedureChildren(nodes, b.Statements)
	return appendTSQLChild(nodes, b.Initialization)
}

func (*ProcedureStatement) statementNode()        {}
func (s ProcedureStatement) TokenLiteral() string { return s.Kind }
func (s *ProcedureStatement) SQL() string {
	if s == nil {
		return ""
	}
	return s.Text
}
func (s ProcedureStatement) Children() []Node {
	var nodes []Node
	for _, e := range s.Exprs {
		nodes = appendTSQLChild(nodes, e)
	}
	nodes = appendTSQLChild(nodes, s.Query)
	for i := range s.Parts {
		nodes = append(nodes, &s.Parts[i])
	}
	return nodes
}

func (p ProcedurePart) TokenLiteral() string { return p.Word }
func (p ProcedurePart) Children() []Node {
	return procedureChildren(appendTSQLChild(nil, p.Condition), p.Statements)
}

func procedureChildren(nodes []Node, stmts []Statement) []Node {
	for _, s := range stmts {
		nodes = appendTSQLChild(nodes, s)
	}
	return nodes
}
