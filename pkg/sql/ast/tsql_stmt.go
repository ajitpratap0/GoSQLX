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

// This file defines typed T-SQL procedural statements and their traversal helpers.

package ast

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// StmtSpan is a procedural statement's source range. End is exclusive.
type StmtSpan struct{ Pos, End models.Location }

// BlockStatement represents BEGIN ... END.
type BlockStatement struct {
	StmtSpan
	Body []Statement
	// Unterminated marks the indexes of the Body statements that no ';'
	// follows in the source; SQL() writes none after them. In T-SQL a ';'
	// can change what the next words mean (ROLLBACK TRANSACTION THROW rolls
	// back a transaction named THROW), so formatting keeps the source's.
	// Empty means every statement gets its ';'. A MERGE is never marked:
	// SQL Server requires its ';', also before END.
	Unterminated StatementMarks
	// Text is the block's source text as the parser keeps verbatim
	// statements (UtilityStatement.Text), for text-based analysis such as
	// the security scanner. It is empty in hand-built trees; SQL() does not
	// use it.
	Text string
}

// TryCatchStatement represents BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH.
type TryCatchStatement struct {
	StmtSpan
	Try, Catch []Statement
	// TryUnterminated and CatchUnterminated mark the Try and Catch
	// statements that no ';' follows in the source; see
	// BlockStatement.Unterminated.
	TryUnterminated, CatchUnterminated StatementMarks
	// Text is the statement's source text; see BlockStatement.Text.
	Text string
}

// IfStatement stores IF and ELSE IF branches in source order without nesting.
type IfStatement struct {
	StmtSpan
	Branches []*IfBranch
	Else     Statement
	// Unterminated marks the bodies whose ";" SQL() leaves out, as
	// BlockStatement.Unterminated does: index i for Branches[i].Then,
	// len(Branches) for Else. The parser marks a body the source did not end
	// with ";", and always the body that ends the statement, which the
	// statement's own terminator ends.
	Unterminated StatementMarks
	// Text is the statement's source text; see BlockStatement.Text.
	Text string
}

// IfBranch is a condition and its statement body.
type IfBranch struct {
	Condition Expression
	Then      Statement
	Pos       models.Location
}

// WhileStatement represents WHILE condition statement.
type WhileStatement struct {
	StmtSpan
	Condition Expression
	Body      Statement
	// BodyUnterminated leaves the ";" after Body out of SQL(): the parser
	// sets it, as the statement's own terminator ends the body (see
	// IfStatement.Unterminated).
	BodyUnterminated bool
	// Text is the statement's source text; see BlockStatement.Text.
	Text string
}

// DeclareStatement declares variables or a named cursor. Vars and Cursor are exclusive.
type DeclareStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text   string
	Vars   []*VariableDecl
	Cursor *CursorDecl
}

// VariableDecl declares a scalar, table, or cursor variable.
// DataType and TableDef preserve their source spelling.
type VariableDecl struct {
	Name     string
	DataType string
	Default  Expression
	TableDef string
	IsCursor bool
	Pos      models.Location
}

// CursorDecl declares a cursor. Options retain source order in uppercase.
type CursorDecl struct {
	Name      string
	Options   []string
	Query     Statement
	ReadOnly  bool
	ForUpdate bool
	UpdateOf  []string
	Pos       models.Location
}

// SetVariableStatement assigns a value or cursor to a variable.
type SetVariableStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text     string
	Variable string
	Operator string
	Value    Expression
	Cursor   *CursorDecl
}

// PrintStatement represents PRINT expression.
type PrintStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text    string
	Message Expression
}

// ReturnStatement represents RETURN with an optional value.
type ReturnStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text  string
	Value Expression
}

// ThrowStatement represents THROW; all expressions are nil for a rethrow.
type ThrowStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text                   string
	Number, Message, State Expression
}

// RaiserrorStatement represents RAISERROR and its optional arguments and options.
type RaiserrorStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text                     string
	Message, Severity, State Expression
	Args                     []Expression
	Options                  []string
}

// WaitForStatement represents WAITFOR DELAY or WAITFOR TIME.
type WaitForStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text  string
	Kind  string
	Value Expression
}

// ExecStatement represents module execution or dynamic SQL execution.
// Keyword preserves EXEC or EXECUTE; Options preserves a WITH clause verbatim.
type ExecStatement struct {
	StmtSpan
	// Text is the verbatim source for analysis, as in BlockStatement.
	Text        string
	Keyword     string
	ReturnVar   string
	Module      ObjectName
	ModuleVar   string
	Args        []*ExecArg
	Dynamic     []Expression
	DynamicArgs []*ExecArg
	As          string
	AsName      string
	AtServer    string
	AtSource    string
	Options     string
}

// ExecArg is a positional or named execution argument.
type ExecArg struct {
	Name    string
	Value   Expression
	Default bool
	Output  bool
	Pos     models.Location
}

// CursorOpStatement represents OPEN, FETCH, CLOSE, or DEALLOCATE.
type CursorOpStatement struct {
	StmtSpan
	Op       string
	Global   bool
	Cursor   string
	FetchDir string
	Offset   Expression
	Into     []string
}

// BreakStatement exits a loop.
type BreakStatement struct{ StmtSpan }

// ContinueStatement starts the next loop iteration.
type ContinueStatement struct{ StmtSpan }

// GotoStatement transfers control to Label.
type GotoStatement struct {
	StmtSpan
	Label string
}

// LabelStatement declares a jump target.
type LabelStatement struct {
	StmtSpan
	Name string
}

// CreateRoutineStatement represents CREATE, CREATE OR ALTER, or ALTER of a
// procedure, function, or trigger. Header preserves unmodelled header clauses.
type CreateRoutineStatement struct {
	StmtSpan
	Kind     string
	Keyword  string
	Alter    bool
	OrAlter  bool
	Name     ObjectName
	Params   []*RoutineParam
	Header   string
	Body     []Statement
	External string
}

// RoutineParam declares a routine parameter and its modifiers.
type RoutineParam struct {
	Name                            string
	DataType                        string
	Default                         Expression
	Output, ReadOnly, Varying, Null bool
	Pos                             models.Location
}
