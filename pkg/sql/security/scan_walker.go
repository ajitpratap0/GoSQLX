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

package security

import (
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// maxPooledScanDepth is the number of ancestor slots kept when a walker is
// returned to the pool (1024 interface slots, 16 KiB); deeper stacks are dropped.
const maxPooledScanDepth = 1024

// scanWalker is exclusively owned between acquire and release. Between scans,
// len(ancestors) == 0 and every slot in ancestors[:cap(ancestors)] is nil.
type scanWalker struct {
	s         *Scanner
	result    *ScanResult
	ancestors []ast.Node
	// tree is the AST being walked; stmtIdx counts its statements as the walk
	// enters them and stmtStart is where the current one begins.
	tree      *ast.AST
	stmtIdx   int
	stmtStart models.Location
	// readOnly is set while walking a top-level SELECT or set operation.
	readOnly bool
}

var scanWalkerPool = sync.Pool{New: func() any {
	return &scanWalker{ancestors: make([]ast.Node, 0, 16)}
}}

func (w *scanWalker) reset(s *Scanner, r *ScanResult, tree *ast.AST) {
	w.s, w.result, w.tree = s, r, tree
	w.stmtIdx, w.stmtStart, w.readOnly = 0, models.Location{}, false
	w.ancestors = w.ancestors[:0]
}

func acquireScanWalker(s *Scanner, r *ScanResult, tree *ast.AST) *scanWalker {
	w, ok := scanWalkerPool.Get().(*scanWalker)
	if !ok {
		w = &scanWalker{ancestors: make([]ast.Node, 0, 16)}
	}
	w.reset(s, r, tree)
	return w
}

func (w *scanWalker) release() (pooled bool) {
	w.s, w.result, w.tree = nil, nil, nil
	if cap(w.ancestors) > maxPooledScanDepth {
		return false
	}
	w.ancestors = w.ancestors[:0]
	scanWalkerPool.Put(w)
	return true
}

func (w *scanWalker) Visit(node ast.Node) (ast.Visitor, error) {
	if w.visit(node) {
		return w, nil
	}
	return nil, nil
}

func (w *scanWalker) visit(node ast.Node) bool {
	if node == nil {
		w.ancestors[len(w.ancestors)-1] = nil
		w.ancestors = w.ancestors[:len(w.ancestors)-1]
		return false
	}
	var parent ast.Node
	if len(w.ancestors) > 0 {
		parent = w.ancestors[len(w.ancestors)-1]
	}
	if len(w.ancestors) == 1 && w.tree != nil && parent == ast.Node(w.tree) {
		// Entering a top-level statement.
		w.stmtStart = models.Location{}
		if len(w.tree.StatementStarts) == len(w.tree.Statements) && w.stmtIdx < len(w.tree.StatementStarts) {
			w.stmtStart = w.tree.StatementStarts[w.stmtIdx]
		}
		w.stmtIdx++
		switch node.(type) {
		case *ast.SelectStatement, *ast.SetOperation, *ast.PipeQuery:
			w.readOnly = true
		default:
			w.readOnly = false
		}
	}
	if join, ok := parent.(*ast.JoinClause); ok && node == &join.Left {
		// Left repeats FROM or an earlier join's right reference,
		// including its subquery and table function.
		return false
	}
	// A finding is placed at the node's own Pos when it carries one, else at
	// the statement start. Each case resolves that itself, so the many nodes
	// with no check (identifiers, literals, lists) skip the lookup.
	at := w.stmtStart
	switch n := node.(type) {
	case *ast.Identifier, *ast.LiteralValue:
		// Leaves with no check: returning false skips the walk's child
		// lookup and the closing Visit(nil), so nothing is pushed.
		return false
	case *ast.BinaryExpression:
		w.s.scanBlindComparison(n, at, w.result)
	case *ast.FunctionCall:
		at = posOr(n.Pos, at)
		w.s.scanFunctionCall(n, at, w.result)
		w.s.scanCondition(n.Filter, at, true, w.result)
	case *ast.TableReference:
		w.s.scanTableReference(n, at, w.result)
	case *ast.SetOperation:
		// Direct operands are already checked by the outer operation.
		// Operations inside CTEs and subqueries start a new check.
		if _, nested := parent.(*ast.SetOperation); !nested {
			w.s.checkUnionInjection(n, false, at, w.result)
		}
	case *ast.SelectStatement:
		at = posOr(n.Pos, at)
		if n.Where != nil {
			w.s.scanSelectWhere(n.Where, at, w.readOnly, w.result)
		}
		if n.Having != nil {
			w.s.scanReadCondition(n.Having, at, w.result)
		}
		if n.Qualify != nil {
			w.s.scanReadCondition(n.Qualify, at, w.result)
		}
		if n.PrewhereClause != nil {
			w.s.scanReadCondition(n.PrewhereClause, at, w.result)
		}
		if n.StartWith != nil {
			w.s.scanCondition(n.StartWith, at, false, w.result)
		}
	case *ast.PipeOperator:
		// The queries of |> UNION are checked like the right operand of UNION.
		at = posOr(n.Pos, at)
		if n.Condition != nil {
			w.s.scanSelectWhere(n.Condition, at, w.readOnly, w.result)
		}
		if set := n.SetOperation; set != nil && strings.EqualFold(set.Operator, "UNION") {
			for _, q := range n.Queries {
				w.s.checkUnionOperand(q, true, false, at, w.result)
			}
		}
	case *ast.ConnectByClause:
		w.s.scanCondition(n.Condition, at, false, w.result)
	case *ast.JoinClause:
		w.s.scanCondition(n.Condition, at, false, w.result)
		w.s.scanCondition(n.MatchCondition, at, false, w.result)
	case *ast.UpdateStatement:
		w.s.scanCondition(n.Where, posOr(n.Pos, at), true, w.result)
	case *ast.Update:
		w.s.scanCondition(n.Where, at, true, w.result)
	case *ast.DeleteStatement:
		w.s.scanCondition(n.Where, posOr(n.Pos, at), true, w.result)
	case *ast.Delete:
		w.s.scanCondition(n.Where, at, true, w.result)
	case *ast.MergeStatement:
		w.s.scanCondition(n.OnCondition, at, false, w.result)
	case *ast.MergeWhenClause:
		w.s.scanCondition(n.Condition, at, false, w.result)
	case *ast.MergeAction:
		w.s.scanCondition(n.Where, at, true, w.result)
		w.s.scanCondition(n.DeleteWhere, at, true, w.result)
	case *ast.WhenClause:
		w.s.scanCondition(n.Condition, at, false, w.result)
	case *ast.OnConflict:
		w.s.scanCondition(n.TargetWhere, at, true, w.result)
		w.s.scanCondition(n.Action.Where, at, true, w.result)
	case *ast.Values:
		w.s.scanStatementText(n.SQL(), at, w.result)
		return false
	case *ast.UtilityStatement:
		w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
		return false
	case *ast.BlockStatement:
		// T-SQL blocks are scanned as their source text, as they were when
		// they parsed to a verbatim UtilityStatement, so findings do not
		// change. A hand-built block without text is walked instead.
		//
		// The same holds for TRY ... CATCH, IF, WHILE and routines below. The text is
		// the source as parsed and is not updated when the tree is edited:
		// code that edits one of these statements, or anything inside it,
		// must render the tree and parse the result again before scanning.
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.TryCatchStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.CopyIntoStatement:
		if w.scanTypedText(n, n.Pos, at) {
			return false
		}
	case *ast.CreateTriggerStatement:
		if w.scanTypedText(n, n.Pos, at) {
			return false
		}
	case *ast.CreateTaskStatement:
		if w.scanTypedText(n, n.Pos, at) {
			return false
		}
	case *ast.MaterializedViewLogStatement:
		if w.scanTypedText(n, n.Pos, at) {
			return false
		}
	case *ast.AlterCompileStatement:
		if w.scanTypedText(n, n.Pos, at) {
			return false
		}
	case *ast.IfStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.WhileStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.CreateRoutineStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.DeclareStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.SetVariableStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.PrintStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.ReturnStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.ThrowStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.RaiserrorStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.WaitForStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.ExecStatement:
		if n.Text != "" {
			w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
			return false
		}
	case *ast.SetStatement:
		w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
		return false
	case *ast.TransactionStatement:
		w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
		return false
	case *ast.UseStatement:
		w.s.scanStatementText(n.Text, posOr(n.Pos, at), w.result)
		return false
	case *ast.UnsupportedStatement:
		w.s.scanStatementText(n.RawSQL, at, w.result)
		return false
	}
	w.ancestors = append(w.ancestors, node)
	return true
}

// scanTypedText scans a typed form of a formerly verbatim statement (COPY
// INTO, CREATE TRIGGER, CREATE TASK, materialized view logs, ALTER ...
// COMPILE) as its source text, as it was scanned when it parsed to a
// UtilityStatement, so findings do not change. It reports false, and the
// node's fields and nested statements are walked instead, for a hand-built
// node without text and for a parsed node changed since parsing, whose text
// no longer describes it (ast.CurrentSourceText).
func (w *scanWalker) scanTypedText(stmt ast.Statement, pos, at models.Location) bool {
	text := ast.CurrentSourceText(stmt)
	if text == "" {
		return false
	}
	w.s.scanStatementText(text, posOr(pos, at), w.result)
	return true
}

// posOr returns p when it is a source position, else fallback.
func posOr(p, fallback models.Location) models.Location {
	if p.Line > 0 {
		return p
	}
	return fallback
}
