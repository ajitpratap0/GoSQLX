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
	"slices"
	"sort"
	"strings"
	"sync"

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
	// Procedural is true for procedural code: a block, a routine, trigger or
	// package body, or a statement inside one. It is false for a single
	// statement, such as LOAD DATA or SET, that is not in a form the parser
	// knows.
	Procedural bool
}

// uncheckedProceduralKinds lists the kinds of top-level verbatim statements
// that are procedural code: their bodies hold statements the parser did not
// look into, so they are always reported. A decoded body is traversed
// instead. Any other verbatim statement is reported when the parser marked it
// Unchecked.
var uncheckedProceduralKinds = map[string]bool{
	"BEGIN": true, "DECLARE": true, "IF": true, "WHILE": true,
	// MariaDB and BigQuery compound statements outside a block.
	"LOOP": true, "REPEAT": true, "FOR": true, "CASE": true,
	"CREATE PROCEDURE": true, "CREATE FUNCTION": true, "CREATE TRIGGER": true,
	"CREATE EVENT": true, "CREATE PACKAGE": true, "CREATE PACKAGE BODY": true,
	"CREATE TYPE BODY": true, "CREATE PROC": true, "CREATE TASK": true,
	"ALTER PROCEDURE": true, "ALTER FUNCTION": true, "ALTER TRIGGER": true,
	"ALTER EVENT": true, "ALTER PROC": true,
}

// UncheckedKindUnknown is the Kind reported for an unchecked statement whose
// leading word is not a recognised statement keyword, for example the
// misspelt "SELEC" of an invalid statement inside a T-SQL block.
const UncheckedKindUnknown = "unknown"

// uncheckedKnownWord reports whether word is a leading keyword a verbatim
// statement can start with. The parser takes a leaf's Kind from the first
// word of its text, so for invalid text it would be arbitrary;
// UncheckedStatements reports such kinds as UncheckedKindUnknown, which keeps
// the set of kinds stable.
func uncheckedKnownWord(word string) bool {
	switch word {
	case "ALTER", "BACKUP", "BEGIN", "BREAK", "CALL", "CASE", "CHECKPOINT",
		"FOR", "LOOP", "RAISE", "REPEAT",
		"CLOSE", "COMMIT", "CONTINUE", "CREATE", "DBCC",
		"DEALLOCATE", "DECLARE", "DELETE", "DENY",
		"DISABLE", "DROP", "ELSE", "ENABLE", "END",
		"EXEC", "EXECUTE", "FETCH", "GOTO", "GRANT",
		"IF", "INSERT", "KILL", "LABEL", "MERGE",
		"OPEN", "PRINT", "RAISERROR", "READTEXT",
		"RECEIVE", "RECONFIGURE", "RESTORE", "RETURN",
		"REVERT", "REVOKE", "ROLLBACK", "SAVE",
		"SELECT", "SEND", "SET", "SETUSER", "SHUTDOWN",
		"THROW", "TRUNCATE", "UPDATE", "UPDATETEXT",
		"USE", "WAITFOR", "WHILE", "WITH", "WRITETEXT":
		return true
	}
	return false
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
	if uncheckedKnownWord(first) {
		return kind
	}
	return UncheckedKindUnknown
}

// UncheckedStatements returns the statements whose text was accepted
// verbatim and not parsed, in source order. It generalises HasOpaqueTSQL and
// covers
//
//   - every verbatim leaf of a RoutineBody that is in none of the forms the
//     parser knows, at its own position,
//   - every UtilityStatement leaf below a typed T-SQL statement (the
//     HasOpaqueTSQL rule), a typed CREATE TRIGGER or a typed Snowflake
//     CREATE TASK (a verbatim trigger or task body, such as a PL/SQL or
//     Snowflake Scripting block or a CALL, is reported with its own kind and
//     position; a trigger or task whose body is fully typed, such as a
//     PostgreSQL EXECUTE FUNCTION trigger or a task running a query, is not
//     reported), and
//   - statements and ALTER TABLE actions the parser keeps as written and
//     whose text is in none of the forms it knows (the Unchecked field of
//     UtilityStatement, SetStatement, UseStatement and
//     AlterTableOperation): LOAD DATA nonsense, SET a b c, and
//   - top-level verbatim procedural code in any dialect: BEGIN / DECLARE
//     blocks, CREATE PROCEDURE (or PROC) / FUNCTION / TRIGGER / EVENT / TASK / PACKAGE [BODY],
//     the matching ALTER PROCEDURE / FUNCTION / TRIGGER / EVENT, and IF / WHILE statements (PL/SQL, MySQL routines, T-SQL fallbacks), and
//   - Oracle WITH FUNCTION / WITH PROCEDURE declarations (WithClause.Declarations),
//     reported once per WITH clause, at its WITH keyword, with kind
//     "WITH FUNCTION" or "WITH PROCEDURE" after its first declaration.
//
// A statement kept as written in a known form, such as GRANT, ALTER PROCEDURE
// with an owner clause, or LOAD DATA INFILE 'f' INTO TABLE t, is not reported. The traversal is iterative; shared or cyclic pointer nodes are visited once per context.
// A nil AST returns nil.
func (a *AST) UncheckedStatements() []UncheckedStatement {
	if a == nil {
		return nil
	}
	sc := getUncheckedScratch()
	defer putUncheckedScratch(sc)
	seen := sc.seen
	var reported map[*UtilityStatement]bool
	var out []UncheckedStatement
	stack := slices.Grow(sc.stack[:0], len(a.Statements))
	for i := len(a.Statements) - 1; i >= 0; i-- {
		stack = append(stack, uncheckedEntry{node: a.Statements[i], index: i})
	}
	kids := sc.kids[:0]
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack[len(stack)-1] = uncheckedEntry{}
		stack = stack[:len(stack)-1]
		if tsqlNilNode(current.node) {
			continue
		}
		value := reflect.ValueOf(current.node)
		if value.Kind() == reflect.Pointer {
			key := uncheckedIdentity{value.Type(), value.Pointer(), current.typed}
			if _, dup := seen[key]; dup {
				continue
			}
			// The node itself is the value so that the visited set keeps it
			// reachable: a transient child freed mid-traversal could otherwise
			// have its address reused by a later node, which would be skipped.
			seen[key] = current.node
		}
		if u, ok := current.node.(*UtilityStatement); ok && u.Body == nil {
			topLevel := a.Statements[current.index] == Statement(u)
			always := !u.Administrative && (current.typed || topLevel && uncheckedProceduralKinds[u.Kind] || isProceduralDo(u))
			if (always || u.Unchecked) && !reported[u] {
				if reported == nil {
					reported = make(map[*UtilityStatement]bool)
				}
				reported[u] = true
				kind := u.Kind // one of the parser's kinds, unless inside a T-SQL block
				if current.typed || current.routine {
					kind = stableUncheckedKind(kind)
				}
				out = append(out, UncheckedStatement{
					Index: current.index, Kind: kind, Pos: u.Pos,
					Procedural: always || current.routine,
				})
			}
			continue
		}
		switch n := current.node.(type) {
		case *SetStatement:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "SET", Pos: n.Pos})
			}
		case *UseStatement:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "USE", Pos: n.Pos})
			}
		case *AlterTableOperation:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "ALTER TABLE", Pos: n.Pos})
			}
		}
		if w, ok := current.node.(*WithClause); ok && w.Declarations != "" {
			out = append(out, UncheckedStatement{Index: current.index, Kind: withDeclarationsKind(w.Declarations), Pos: w.Pos, Procedural: true})
		}
		switch n := current.node.(type) {
		case *CreateRoutineStatement:
			if n.BigQuery != nil {
				current.routine = true
			} else {
				current.typed = true
			}
		case *ProcedureStatement, *RoutineBody:
			current.routine = true
		case *BlockStatement, *TryCatchStatement, *IfStatement, *WhileStatement,
			*DeclareStatement, *SetVariableStatement, *PrintStatement, *ReturnStatement,
			*ThrowStatement, *RaiserrorStatement, *WaitForStatement, *ExecStatement,
			*CursorOpStatement, *BreakStatement, *ContinueStatement, *GotoStatement,
			*LabelStatement, *CreateTriggerStatement, *CreateTaskStatement:
			current.typed = true
		}
		kids = appendChildren(kids[:0], current.node)
		for _, child := range kids {
			stack = append(stack, uncheckedEntry{child, current.index, current.typed, current.routine})
		}
		clear(kids)
	}
	sc.stack, sc.kids, sc.done = stack, kids, true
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

// isProceduralDo reports whether u is a PostgreSQL DO statement with a
// dollar-quoted block of code.
func isProceduralDo(u *UtilityStatement) bool {
	return u.Kind == "DO" && strings.Contains(u.Text, "$")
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

// uncheckedEntry is one pending node of the UncheckedStatements traversal:
// the node, the index of its top-level statement, and whether it is below a
// typed procedural statement, whose verbatim leaves are all unchecked, or in
// a RoutineBody, whose leaves carry the parser's verdict.
type uncheckedEntry struct {
	node    Node
	index   int
	typed   bool
	routine bool
}

// uncheckedIdentity keys the visited set of UncheckedStatements: a pointer
// node is expanded once per (type, address, typed context).
type uncheckedIdentity struct {
	typ   reflect.Type
	ptr   uintptr
	typed bool
}

// uncheckedScratch is the reusable state of one UncheckedStatements call.
// done reports that the traversal completed, which leaves stack and kids
// empty with every consumed slot already zeroed. peak is the largest number
// of entries seen has held, which bounds its capacity.
type uncheckedScratch struct {
	seen  map[uncheckedIdentity]Node
	stack []uncheckedEntry
	kids  []Node
	done  bool
	peak  int
}

// maxPooledUnchecked caps the visited-set entries and buffer capacity kept in
// uncheckedPool, so that one very large tree does not pin its memory.
const maxPooledUnchecked = 8192

// uncheckedShrinkMin is the visited-set peak above which a scratch whose
// last call used under a quarter of that peak gets a fresh, small map:
// clearing a map costs time in proportion to its capacity, so a map grown by
// one large tree would otherwise slow every later small call.
const uncheckedShrinkMin = 512

var uncheckedPool = sync.Pool{
	New: func() any { return newUncheckedScratch() },
}

func newUncheckedScratch() *uncheckedScratch {
	return &uncheckedScratch{seen: make(map[uncheckedIdentity]Node)}
}

func getUncheckedScratch() *uncheckedScratch {
	sc, ok := uncheckedPool.Get().(*uncheckedScratch)
	if !ok {
		sc = newUncheckedScratch()
	}
	return sc
}

// putUncheckedScratch clears sc and returns it to the pool. The traversal
// zeroes stack and child-buffer slots as it consumes them, so only the visited
// set needs clearing. A scratch whose traversal did not complete (a Children
// method panicked) may still reference the AST and is dropped, as is one
// that grew past maxPooledUnchecked.
func putUncheckedScratch(sc *uncheckedScratch) {
	n := len(sc.seen)
	if !sc.done || n > maxPooledUnchecked || cap(sc.stack) > maxPooledUnchecked || cap(sc.kids) > maxPooledUnchecked {
		return
	}
	sc.peak = max(sc.peak, n)
	if sc.peak > uncheckedShrinkMin && n*4 < sc.peak {
		sc.seen, sc.peak = make(map[uncheckedIdentity]Node, n), n
	} else {
		clear(sc.seen)
	}
	sc.stack, sc.kids, sc.done = sc.stack[:0], sc.kids[:0], false
	uncheckedPool.Put(sc)
}
