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
	Declarations   *ProcedurePart
	Statements     []Statement
	Initialization *ProcedurePart

	// Name is the unqualified name that can qualify a routine parameter.
	Name       string
	NameQuoted bool
	NameFlags  RoutineNameFlags
	// TableOutputs counts the trailing Names declared by RETURNS TABLE.
	TableOutputs int
	// TriggerType is "trigger" or "event_trigger" for a PostgreSQL trigger function.
	TriggerType string
}

// ProcedureStatement is a procedural construct within a RoutineBody.
// Names are local bindings, Exprs the operands, and Query the statement
// associated with a cursor. GoogleSQL renders the fields directly. Other
// procedural languages use Text as the source for SQL even after edits.
type ProcedureStatement struct {
	StmtSpan
	Kind, Label, Text string
	BigQuery          bool
	EndLabel          string // optional repeated label after END
	Names             []string
	Exprs             []Expression
	Query             Statement
	Parts             []ProcedurePart

	NameFlags   RoutineNameFlags
	LabelQuoted bool
}

// RoutineNameFlag describes a declaration in the parallel Names slice.
type RoutineNameFlag uint16

const (
	RoutineNameQuoted RoutineNameFlag = 1 << iota
	RoutineNameRecord
	RoutineNameNonValue // A declaration in a separate namespace, such as a MySQL cursor.
)

// RoutineNameFlags stores binding details only up to the last marked name.
type RoutineNameFlags []RoutineNameFlag

// At returns the flags at i, or zero for an unmarked name.
func (f RoutineNameFlags) At(i int) RoutineNameFlag {
	if i >= len(f) {
		return 0
	}
	return f[i]
}

// Mark records flags for the name at i.
func (f *RoutineNameFlags) Mark(i int, flag RoutineNameFlag) {
	if flag == 0 {
		return
	}
	if i >= len(*f) {
		*f = append(*f, make([]RoutineNameFlag, i+1-len(*f))...)
	}
	(*f)[i] |= flag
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
	if s.BigQuery {
		return s.RenderSQL(DDLStyle{})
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
