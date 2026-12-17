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
	"sort"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// UncheckedStatement describes a statement the parser accepted but kept as
// verbatim text, so its syntax was not fully checked.
type UncheckedStatement struct {
	// Index is the position of the enclosing top-level statement in
	// AST.Statements.
	Index int
	// Kind is the verbatim statement's leading kind (UtilityStatement.Kind),
	// for example "BEGIN", "CREATE PROCEDURE" or "SET", or
	// UncheckedKindUnknown when the text does not start with a known keyword.
	Kind string
	// Pos is where the verbatim text starts.
	Pos models.Location
}

// uncheckedProceduralKinds lists the kinds of top-level verbatim statements
// that are procedural code: their bodies hold statements the parser does not
// look into. Other top-level verbatim statements (GRANT, SHOW, COMMENT, ...)
// are complete statements whose grammar is simply not modelled, so they are
// not reported.
var uncheckedProceduralKinds = map[string]bool{
	"BEGIN": true, "DECLARE": true, "IF": true, "WHILE": true,
	// MariaDB and BigQuery compound statements outside a block.
	"LOOP": true, "REPEAT": true, "FOR": true, "CASE": true,
	"CREATE PROCEDURE": true, "CREATE FUNCTION": true, "CREATE TRIGGER": true,
	"CREATE EVENT": true, "CREATE PACKAGE": true, "CREATE PACKAGE BODY": true,
	"CREATE TYPE BODY": true, "CREATE PROC": true, "CREATE TASK": true,
	"ALTER PROCEDURE": true, "ALTER FUNCTION": true, "ALTER TRIGGER": true,
	"ALTER EVENT": true,
}

// UncheckedKindUnknown is the Kind reported for an unchecked statement whose
// leading word is not a recognised statement keyword, for example the
// misspelt "SELEC" of an invalid statement inside a T-SQL block.
const UncheckedKindUnknown = "unknown"

// uncheckedKnownWords lists the leading keywords a verbatim statement can
// start with. The parser takes a leaf's Kind from the first word of its text,
// so for invalid text it would be arbitrary; UncheckedStatements reports
// such kinds as UncheckedKindUnknown, which keeps the set of kinds stable.
var uncheckedKnownWords = map[string]bool{
	"ALTER": true, "BACKUP": true, "BEGIN": true, "BREAK": true, "CALL": true, "CASE": true, "CHECKPOINT": true,
	"FOR": true, "LOOP": true, "RAISE": true, "REPEAT": true,
	"CLOSE": true, "COMMIT": true, "CONTINUE": true, "CREATE": true, "DBCC": true,
	"DEALLOCATE": true, "DECLARE": true, "DELETE": true, "DENY": true,
	"DISABLE": true, "DROP": true, "ELSE": true, "ENABLE": true, "END": true,
	"EXEC": true, "EXECUTE": true, "FETCH": true, "GOTO": true, "GRANT": true,
	"IF": true, "INSERT": true, "KILL": true, "LABEL": true, "MERGE": true,
	"OPEN": true, "PRINT": true, "RAISERROR": true, "READTEXT": true,
	"RECEIVE": true, "RECONFIGURE": true, "RESTORE": true, "RETURN": true,
	"REVERT": true, "REVOKE": true, "ROLLBACK": true, "SAVE": true,
	"SELECT": true, "SEND": true, "SET": true, "SETUSER": true, "SHUTDOWN": true,
	"THROW": true, "TRUNCATE": true, "UPDATE": true, "UPDATETEXT": true,
	"USE": true, "WAITFOR": true, "WHILE": true, "WITH": true, "WRITETEXT": true,
}

// stableUncheckedKind returns kind when its first word is a known statement
// keyword and UncheckedKindUnknown otherwise.
func stableUncheckedKind(kind string) string {
	first := kind
	for i := 0; i < len(kind); i++ {
		if kind[i] == ' ' {
			first = kind[:i]
			break
		}
	}
	if uncheckedKnownWords[first] {
		return kind
	}
	return UncheckedKindUnknown
}

// UncheckedStatements returns the statements whose text was accepted
// verbatim and not parsed, in source order. It generalises HasOpaqueTSQL and
// covers
//
//   - every UtilityStatement below a typed T-SQL statement (the
//     HasOpaqueTSQL rule), a typed CREATE TRIGGER or a typed Snowflake
//     CREATE TASK (a verbatim trigger or task body, such as a PL/SQL or
//     Snowflake Scripting block or a CALL, is reported with its own kind and
//     position; a trigger or task whose body is fully typed, such as a
//     PostgreSQL EXECUTE FUNCTION trigger or a task running a query, is not
//     reported), and
//   - top-level verbatim procedural code in any dialect: BEGIN / DECLARE
//     blocks, CREATE PROCEDURE (or PROC) / FUNCTION / TRIGGER / EVENT / TASK / PACKAGE [BODY],
//     the matching ALTER PROCEDURE / FUNCTION / TRIGGER / EVENT, and IF / WHILE statements (PL/SQL, MySQL routines, T-SQL fallbacks), and
//   - Oracle WITH FUNCTION / WITH PROCEDURE declarations (WithClause.Declarations),
//     reported once per WITH clause, at its WITH keyword, with kind
//     "WITH FUNCTION" or "WITH PROCEDURE" after its first declaration.
//
// Other top-level verbatim statements are not reported. The traversal is
// iterative; shared or cyclic pointer nodes are visited once per context.
// A nil AST returns nil.
func (a *AST) UncheckedStatements() []UncheckedStatement {
	if a == nil {
		return nil
	}
	type entry struct {
		node  Node
		index int
		typed bool
	}
	type identity struct {
		typ   reflect.Type
		ptr   uintptr
		typed bool
	}
	seen := make(map[identity]bool)
	reported := make(map[*UtilityStatement]bool)
	var out []UncheckedStatement
	stack := make([]entry, 0, len(a.Statements))
	for i := len(a.Statements) - 1; i >= 0; i-- {
		stack = append(stack, entry{node: a.Statements[i], index: i})
	}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if tsqlNilNode(current.node) {
			continue
		}
		value := reflect.ValueOf(current.node)
		if value.Kind() == reflect.Pointer {
			key := identity{value.Type(), value.Pointer(), current.typed}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		if u, ok := current.node.(*UtilityStatement); ok {
			topLevel := a.Statements[current.index] == Statement(u)
			if (current.typed || (topLevel && uncheckedProceduralKinds[u.Kind])) && !reported[u] {
				reported[u] = true
				out = append(out, UncheckedStatement{Index: current.index, Kind: stableUncheckedKind(u.Kind), Pos: u.Pos})
			}
			continue
		}
		if w, ok := current.node.(*WithClause); ok && w.Declarations != "" {
			out = append(out, UncheckedStatement{Index: current.index, Kind: withDeclarationsKind(w.Declarations), Pos: w.Pos})
		}
		switch current.node.(type) {
		case *BlockStatement, *TryCatchStatement, *IfStatement, *WhileStatement,
			*DeclareStatement, *SetVariableStatement, *PrintStatement, *ReturnStatement,
			*ThrowStatement, *RaiserrorStatement, *WaitForStatement, *ExecStatement,
			*CursorOpStatement, *BreakStatement, *ContinueStatement, *GotoStatement,
			*LabelStatement, *CreateRoutineStatement, *CreateTriggerStatement, *CreateTaskStatement:
			current.typed = true
		}
		for _, child := range current.node.Children() {
			stack = append(stack, entry{child, current.index, current.typed})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		if out[i].Pos.Line != out[j].Pos.Line {
			return out[i].Pos.Line < out[j].Pos.Line
		}
		return out[i].Pos.Column < out[j].Pos.Column
	})
	return out
}

// withDeclarationsKind is the unchecked kind of an Oracle WITH clause's
// declarations, named after the first one: "WITH PROCEDURE" or
// "WITH FUNCTION".
func withDeclarationsKind(declarations string) string {
	const procedure = "PROCEDURE"
	if len(declarations) >= len(procedure) && strings.EqualFold(declarations[:len(procedure)], procedure) {
		return "WITH PROCEDURE"
	}
	return "WITH FUNCTION"
}
