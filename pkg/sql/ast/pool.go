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

// This file implements comprehensive object pooling for all major AST node types
// using sync.Pool. The pooling system provides 60-80% memory reduction in production
// workloads and 95%+ pool hit rates with proper usage patterns.
//
// IMPORTANT: Always use defer when returning pooled objects to prevent leaks.
// See doc.go for complete pooling documentation and usage examples.
package ast

import (
	"sync"
	"sync/atomic"

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
	"github.com/ajitpratap0/GoSQLX/internal/poolstats"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/internal/astrelease"
)

// poolLeakCount counts expressions that exceeded PutExpression's iterative
// work-queue cap and were drained via the recursive fallback. Non-zero values
// mean the AST is pathologically large (>MaxWorkQueueSize nodes in a single
// cleanup) or the queue algorithm needs tuning. Exposed via PoolLeakCount().
var poolLeakCount atomic.Uint64

// PoolLeakCount returns the number of times PutExpression's iterative cleanup
// exceeded MaxWorkQueueSize and fell back to recursive drain. A non-zero
// return does NOT indicate a leak — the recursive drain still releases every
// node — but it flags that the work-queue cap was hit. Used for diagnostics
// and by leak tests.
func PoolLeakCount() uint64 {
	return poolLeakCount.Load()
}

// ResetPoolLeakCount zeroes the pool-leak counter. Test-only helper.
func ResetPoolLeakCount() {
	poolLeakCount.Store(0)
}

// Pool configuration constants control cleanup behavior to prevent resource exhaustion.
const (
	// MaxCleanupDepth limits recursion depth to prevent stack overflow during cleanup.
	// Set to 100 based on typical SQL query complexity. Deeply nested expressions
	// use iterative cleanup instead of recursion.
	MaxCleanupDepth = 100

	// MaxWorkQueueSize limits the total number of nodes that the iterative
	// PutExpression cleanup loop will process before resizing protection kicks in.
	// Historically this was 1000 and cleanup silently stopped after that,
	// leaking every remaining node (hundreds per parse for large IN lists).
	//
	// The value is now 100_000, large enough to drain every realistic SQL AST
	// (even a 10k-element IN list or deeply nested CTE forest) in a single
	// pass. The work queue itself is bounded by the live AST size — nodes
	// are pointers already allocated — so this does not materially increase
	// peak memory vs. the AST that already exists.
	//
	// If the cap is ever hit, PutExpression falls back to a depth-limited
	// recursive drain (bounded by MaxCleanupDepth) for the remaining queue
	// so no pooled nodes are silently leaked. See PutExpression for details.
	MaxWorkQueueSize = 100_000
)

var (
	// DDL statement pools
	createTableStmtPool = sync.Pool{
		New: func() any {
			return &CreateTableStatement{
				Columns:     make([]ColumnDef, 0, 4),
				Constraints: make([]TableConstraint, 0, 2),
				Inherits:    make([]string, 0),
				Options:     make([]TableOption, 0),
			}
		},
	}

	alterTableStmtPool = sync.Pool{
		New: func() any {
			return &AlterTableStatement{
				Actions: make([]AlterTableAction, 0, 2),
			}
		},
	}

	createIndexStmtPool = sync.Pool{
		New: func() any {
			return &CreateIndexStatement{
				Columns: make([]IndexColumn, 0, 4),
			}
		},
	}

	mergeStmtPool = sync.Pool{
		New: func() any {
			return &MergeStatement{
				WhenClauses: make([]*MergeWhenClause, 0, 2),
				Output:      make([]Expression, 0, 2),
			}
		},
	}

	createViewStmtPool = sync.Pool{
		New: func() any {
			return &CreateViewStatement{
				Columns: make([]string, 0),
			}
		},
	}

	createMaterializedViewStmtPool = sync.Pool{
		New: func() any {
			return &CreateMaterializedViewStatement{
				Columns: make([]string, 0),
			}
		},
	}

	refreshMaterializedViewStmtPool = sync.Pool{
		New: func() any {
			return &RefreshMaterializedViewStatement{}
		},
	}

	dropStmtPool = sync.Pool{
		New: func() any {
			return &DropStatement{
				Names: make([]string, 0, 2),
			}
		},
	}

	truncateStmtPool = sync.Pool{
		New: func() any {
			return &TruncateStatement{
				Tables: make([]string, 0, 2),
			}
		},
	}

	showStmtPool = sync.Pool{
		New: func() any {
			return &ShowStatement{}
		},
	}

	describeStmtPool = sync.Pool{
		New: func() any {
			return &DescribeStatement{}
		},
	}

	unsupportedStmtPool = sync.Pool{
		New: func() any {
			return &UnsupportedStatement{}
		},
	}

	replaceStmtPool = sync.Pool{
		New: func() any {
			return &ReplaceStatement{
				Columns: make([]Expression, 0, 4),
				Values:  make([][]Expression, 0, 4),
			}
		},
	}

	alterStmtPool = sync.Pool{
		New: func() any {
			return &AlterStatement{}
		},
	}

	// AST node pools
	astPool = alignedpool.New(func() any {
		// One allocation holds the AST and backing arrays covering the
		// parser's 1-2 statement estimate, so a fresh AST needs no further
		// allocation; ReleaseAST keeps any grown capacity.
		b := &astBlock{}
		b.ast.Statements = b.stmts[:0]
		b.ast.StatementStarts = b.starts[:0]
		b.ast.StatementEnds = b.ends[:0]
		return &b.ast
	})

	// Statement pools
	selectStmtPool = sync.Pool{
		New: func() any {
			return &SelectStatement{
				Columns: make([]Expression, 0, 4),
				OrderBy: make([]OrderByExpression, 0, 1),
			}
		},
	}

	insertStmtPool = sync.Pool{
		New: func() any {
			return &InsertStatement{
				Columns: make([]Expression, 0, 4),
				Values:  make([][]Expression, 0, 4),
			}
		},
	}

	updateStmtPool = sync.Pool{
		New: func() any {
			return &UpdateStatement{
				Assignments: make([]UpdateExpression, 0, 4),
			}
		},
	}

	deleteStmtPool = sync.Pool{
		New: func() any {
			return &DeleteStatement{}
		},
	}

	// Expression pools
	identifierPool = sync.Pool{
		New: func() any {
			return &Identifier{}
		},
	}

	binaryExprPool = sync.Pool{
		New: func() any {
			return &BinaryExpression{}
		},
	}

	// Add a pool for LiteralValue to reduce allocations
	literalValuePool = sync.Pool{
		New: func() any {
			return &LiteralValue{}
		},
	}

	updateExprPool = sync.Pool{
		New: func() any {
			return &UpdateExpression{}
		},
	}

	// Additional expression pools for common expression types
	functionCallPool = sync.Pool{
		New: func() any {
			return &FunctionCall{
				Arguments: make([]Expression, 0, 4),
			}
		},
	}

	caseExprPool = sync.Pool{
		New: func() any {
			return &CaseExpression{
				WhenClauses: make([]WhenClause, 0, 2),
			}
		},
	}

	betweenExprPool = sync.Pool{
		New: func() any {
			return &BetweenExpression{}
		},
	}

	inExprPool = sync.Pool{
		New: func() any {
			return &InExpression{
				List: make([]Expression, 0, 4),
			}
		},
	}

	tupleExprPool = sync.Pool{
		New: func() any {
			return &TupleExpression{
				Expressions: make([]Expression, 0, 4),
			}
		},
	}

	arrayConstructorPool = sync.Pool{
		New: func() any {
			return &ArrayConstructorExpression{
				Elements: make([]Expression, 0, 4),
			}
		},
	}

	subqueryExprPool = sync.Pool{
		New: func() any {
			return &SubqueryExpression{}
		},
	}

	castExprPool = sync.Pool{
		New: func() any {
			return &CastExpression{}
		},
	}

	intervalExprPool = sync.Pool{
		New: func() any {
			return &IntervalExpression{}
		},
	}

	arraySubscriptExprPool = sync.Pool{
		New: func() any {
			return &ArraySubscriptExpression{
				Indices: make([]Expression, 0, 2), // Most common: 1-2 dimensions
			}
		},
	}

	arraySliceExprPool = sync.Pool{
		New: func() any {
			return &ArraySliceExpression{}
		},
	}

	// Additional expression pools for complete coverage
	existsExprPool = sync.Pool{
		New: func() any {
			return &ExistsExpression{}
		},
	}

	anyExprPool = sync.Pool{
		New: func() any {
			return &AnyExpression{}
		},
	}

	allExprPool = sync.Pool{
		New: func() any {
			return &AllExpression{}
		},
	}

	listExprPool = sync.Pool{
		New: func() any {
			return &ListExpression{
				Values: make([]Expression, 0, 4),
			}
		},
	}

	unaryExprPool = sync.Pool{
		New: func() any {
			return &UnaryExpression{}
		},
	}

	extractExprPool = sync.Pool{
		New: func() any {
			return &ExtractExpression{}
		},
	}

	positionExprPool = sync.Pool{
		New: func() any {
			return &PositionExpression{}
		},
	}

	substringExprPool = sync.Pool{
		New: func() any {
			return &SubstringExpression{}
		},
	}

	aliasedExprPool = sync.Pool{
		New: func() any {
			return &AliasedExpression{}
		},
	}

	// Slice pools
	exprSlicePool = sync.Pool{
		New: func() any {
			s := make([]Expression, 0, 16) // Double capacity for better performance
			return &s
		},
	}

	createSequencePool = sync.Pool{
		New: func() any { return &CreateSequenceStatement{} },
	}

	dropSequencePool = sync.Pool{
		New: func() any { return &DropSequenceStatement{} },
	}

	alterSequencePool = sync.Pool{
		New: func() any { return &AlterSequenceStatement{} },
	}

	// putExpressionWorkQueuePool recycles the iterative work-queue slice used
	// by putExpressionImpl. Pre-fix, putExpressionImpl allocated a fresh
	// []Expression with cap 32 on every call — that fires 10-100× per parse
	// in hot paths (complex SELECTs, deep expression trees), contributing
	// measurable alloc-rate and GC pressure to an otherwise zero-copy hot
	// path. Pooling the queue reclaims the allocation.
	//
	// Storing a *[]Expression (not []Expression) avoids the slice-header
	// boxing allocation that happens when you store a slice in an interface.
	// Callers must write the mutated slice header back to the pointer
	// before Put so subsequent Get sees the grown capacity.
	putExpressionWorkQueuePool = sync.Pool{
		New: func() any {
			s := make([]Expression, 0, 32)
			return &s
		},
	}
)

// maxPooledWorkQueueCap is the largest work-queue capacity that
// putExpressionImpl returns to putExpressionWorkQueuePool. Queues that grew
// beyond this (one wide IN/VALUES list) are dropped instead of returned, so
// the pool never pins a large backing array nor makes later Puts pay for it.
const maxPooledWorkQueueCap = 1024

// astBlock lays out a pooled AST together with the initial backing arrays of
// its Statements and StatementStarts slices.
type astBlock struct {
	ast    AST
	stmts  [2]Statement
	starts [2]models.Location
	ends   [2]models.Location
}

// maxPooledComments is the largest AST.Comments capacity ReleaseAST keeps
// (64 KiB of models.Comment); larger slices are dropped.
const maxPooledComments = 1024

// NewAST retrieves a new AST container from the pool.
//
// NewAST returns a pooled AST container with pre-allocated statement capacity.
// This is the primary entry point for creating AST objects with memory pooling.
//
// Usage Pattern (MANDATORY):
//
//	astObj := ast.NewAST()
//	defer ast.ReleaseAST(astObj)  // ALWAYS use defer to prevent leaks
//
//	// Use astObj...
//
// The returned AST has:
//   - Empty Statements slice with capacity for 8 statements
//   - Clean state ready for population
//
// Performance:
//   - 95%+ pool hit rate in production workloads
//   - Eliminates allocation overhead for AST containers
//   - Reduces GC pressure by reusing objects
//
// CRITICAL: Always call ReleaseAST() when done, preferably via defer.
// Failure to return objects to the pool causes memory leaks and degrades
// performance by forcing new allocations.
//
// Example:
//
//	func parseQuery(sql string) (*ast.AST, error) {
//	    astObj := ast.NewAST()
//	    defer ast.ReleaseAST(astObj)
//
//	    // Parse and populate AST
//	    stmt := ast.GetSelectStatement()
//	    defer ast.PutSelectStatement(stmt)
//	    // ... build statement ...
//	    astObj.Statements = append(astObj.Statements, stmt)
//
//	    return astObj, nil
//	}
//
// See also: ReleaseAST(), GetSelectStatement(), GetInsertStatement()
func NewAST() *AST {
	poolstats.AST.Get()
	return astPool.Get().(*AST)
}

// ReleaseAST returns an AST container to the pool for reuse.
//
// ReleaseAST cleans up and returns the AST to the pool, allowing it to be
// reused in future NewAST() calls. This is critical for memory efficiency
// and performance.
//
// Fast path: when the parser built the tree and drew no node from a pool, the
// release walk is skipped (it would Put only heap-built nodes into pools the
// parser never draws from); hand-built trees and parser trees with pooled
// draws always take the walk. The flag is a parse-time snapshot: pooled nodes
// spliced into the tree later only lose recycling to the GC.
//
// Cleanup Process:
//  1. Walks every statement and Puts only these node types: TupleExpression,
//     ArrayConstructorExpression, ArraySubscriptExpression and
//     ArraySliceExpression nested anywhere in the tree, and Unsupported,
//     Alter, Show, Describe, Replace and the three sequence statements
//  2. Leaves every other node (Identifier, LiteralValue, BinaryExpression,
//     FunctionCall, Select/Insert/Update/DeleteStatement, ...) to the GC:
//     the parser builds those as heap literals, so putting them would only
//     grow pools nobody reads from. DDL statements (CREATE TABLE/INDEX/VIEW,
//     DROP, ...) are not drawn from pools either, but their Put* functions
//     still recycle everything they reach, and so does the query inside
//     CREATE VIEW / CREATE MATERIALIZED VIEW (possible follow-up)
//  3. Clears all statement references and resets the Statements slice
//     (preserves capacity)
//  4. Returns the AST container to astPool
//
// Trees built by hand from Get* nodes should be returned with the matching
// Put* function (PutSelectStatement, PutExpression, ...), which still
// recycles every pooled node type. No node may be used after ReleaseAST.
//
// Usage Pattern (MANDATORY):
//
//	astObj := ast.NewAST()
//	defer ast.ReleaseAST(astObj)  // ALWAYS use defer
//
// Parameters:
//   - ast: AST container to return (nil-safe, ignores nil)
//
// The function is nil-safe and will return immediately if passed a nil AST.
//
// CRITICAL: This function must be called for every AST obtained from NewAST().
// Use defer immediately after NewAST() to ensure cleanup even on error paths.
//
// Performance Impact:
//   - Returns the AST container and parser-drawn nodes for reuse
//   - Does no pool work for node types the parser never draws
//   - Essential for sustained high throughput (1.38M+ ops/sec)
//
// Example - Correct usage:
//
//	func processSQL(sql string) error {
//	    astObj := ast.NewAST()
//	    defer ast.ReleaseAST(astObj)  // Cleanup guaranteed
//
//	    // ... process astObj ...
//	    return nil
//	}
//
// See also: NewAST(), PutSelectStatement(), PutInsertStatement()
func ReleaseAST(ast *AST) {
	if ast == nil {
		return
	}

	if ast.noPooledDraws() {
		// The parser built this tree and drew no pooled node into it, so the
		// release walk would Put only heap-built nodes into pools the parser
		// never draws from (e.g. DROP/CREATE VIEW). Drop the references only.
		clear(ast.Statements)
	} else {
		// Clean up all statements
		for i := range ast.Statements {
			releaseStatement(ast.Statements[i], releaseDrawn)
			ast.Statements[i] = nil
		}
	}

	// Reset slice but keep capacity
	ast.Statements = ast.Statements[:0]
	ast.StatementStarts = ast.StatementStarts[:0]
	ast.StatementEnds = ast.StatementEnds[:0]
	ast.ExecuteSlash = nil
	ast.ExecuteSlashPositions = nil
	ast.UnicodeIdentifiers = nil
	ast.resetTail()

	// Reset comments but keep capacity; clear drops the Text strings so the
	// pooled AST does not retain them (clear on nil is a no-op). A slice
	// grown past maxPooledComments is dropped instead of kept in the pool.
	if cap(ast.Comments) > maxPooledComments {
		ast.Comments = nil
	} else {
		clear(ast.Comments)
		ast.Comments = ast.Comments[:0]
	}

	// Return to pool
	poolstats.AST.Put()
	astPool.Put(ast)
}

// ReleaseStatements returns a slice of statements back to their respective pools.
// Use this to clean up statements returned by ParseWithRecovery, which returns
// []Statement rather than an *AST. It applies the same release policy as
// ReleaseAST: only node types the parser draws from pools are recycled.
//
// Example:
//
//	stmts, errs := parser.ParseWithRecovery(tokens)
//	defer ast.ReleaseStatements(stmts)
//	// ... process stmts and errs ...
func ReleaseStatements(stmts []Statement) {
	releaseStatements(stmts, releaseDrawn)
}

func releaseStatements(stmts []Statement, mode releaseMode) {
	for i := range stmts {
		if stmts[i] == nil {
			continue
		}
		releaseStatement(stmts[i], mode)
		stmts[i] = nil
	}
}

func releaseProcedurePart(part *ProcedurePart, mode releaseMode) {
	if part != nil {
		releaseExpression(part.Condition, mode)
		releaseStatements(part.Statements, mode)
		*part = ProcedurePart{}
	}
}

// releaseStatement returns a single Statement to its pool.
// This is the central dispatch used by both ReleaseAST and ReleaseStatements
// (mode releaseDrawn) and by PutCreateView/MaterializedViewStatement
// (mode releaseAll). Only Select/Insert/Update/Delete/Merge/Replace/CreateTable honour mode; every other
// pooled statement is always Put.
func releaseStatement(stmt Statement, mode releaseMode) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *CreateWorkloadStatement:
		releaseExpression(s.Cluster, mode)
		for _, setting := range s.Settings {
			releaseExpression(setting.Value, mode)
		}
		*s = CreateWorkloadStatement{}
	case *CreateResourceStatement:
		releaseExpression(s.Cluster, mode)
		*s = CreateResourceStatement{}
	case *ClickHouseExecuteAsStatement:
		releaseExpression(s.User, mode)
		releaseStatement(s.Body, mode)
		*s = ClickHouseExecuteAsStatement{}
	case *TableQuery:
		s.Tail.release(mode)
	case *ParenthesizedQuery:
		releaseStatement(s.Body, mode)
		s.Tail.release(mode)
	case *SignalStatement:
		for _, item := range s.Items {
			releaseExpression(item.Value, mode)
		}
		s.Items = nil
	case *GetDiagnosticsStatement:
		releaseExpression(s.Condition, mode)
		for _, item := range s.Items {
			releaseExpression(item.Value, mode)
		}
		s.Condition, s.Items = nil, nil
	case *CloneStatement:
		releaseExpression(s.LocalDirectory, mode)
		s.LocalDirectory = nil
	case *ImportTableStatement:
		for _, e := range s.Files {
			releaseExpression(e, mode)
		}
		s.Files = nil
	case *UtilityStatement:
		if s != nil && s.Body != nil {
			body := s.Body
			s.Body = nil
			releaseProcedurePart(body.Declarations, mode)
			releaseStatements(body.Statements, mode)
			releaseProcedurePart(body.Initialization, mode)
			*body = RoutineBody{}
		}
	case *ProcedureStatement:
		if s != nil {
			old := *s
			*s = ProcedureStatement{}
			for _, e := range old.Exprs {
				releaseExpression(e, mode)
			}
			releaseStatement(old.Query, mode)
			for i := range old.Parts {
				releaseProcedurePart(&old.Parts[i], mode)
			}
		}
	case *BlockStatement, *TryCatchStatement, *IfStatement, *WhileStatement, *DeclareStatement, *SetVariableStatement, *PrintStatement, *ReturnStatement, *ThrowStatement, *RaiserrorStatement, *WaitForStatement, *ExecStatement, *CursorOpStatement, *BreakStatement, *ContinueStatement, *GotoStatement, *LabelStatement, *CreateRoutineStatement:
		releaseTSQLNode(s, mode)
	case *SymmetricKeyStatement:
		// Name and Protector are inline identifiers.
		releaseExpression(s.Owner, mode)
		releaseExpression(s.Password, mode)
	case *ConversationTimerStatement:
		releaseExpression(s.Conversation, mode)
		releaseExpression(s.Timeout, mode)
	case *SendStatement:
		releaseExpression(s.Conversation, mode)
		releaseExpression(s.MessageType, mode)
		releaseExpression(s.Body, mode)
	case *ReceiveStatement:
		if s.Top != nil {
			releaseExpression(s.Top.Count, mode)
		}
		putExpressions(s.Columns, mode)
		releaseExpression(s.Queue, mode)
		releaseExpression(s.Into, mode)
		releaseExpression(s.Where, mode)
	case *CreateTableFunctionStatement, *ModelOptionsStatement, *UndropSchemaStatement, *CopyIntoStatement, *CreateTriggerStatement, *CreateTaskStatement,
		*MaterializedViewLogStatement, *AlterCompileStatement:
		releaseTypedUtility(s, mode)
	case *SelectStatement:
		releaseSelectStatement(s, mode)
	case *InsertStatement:
		releaseInsertStatement(s, mode)
	case *UpdateStatement:
		releaseUpdateStatement(s, mode)
	case *DeleteStatement:
		releaseDeleteStatement(s, mode)
	case *CreateTableStatement:
		releaseCreateTableStatement(s, mode)
	case *AlterTableStatement:
		PutAlterTableStatement(s)
	case *CreateIndexStatement:
		PutCreateIndexStatement(s)
	case *MergeStatement:
		releaseMergeStatement(s, mode)
	case *CreateViewStatement:
		PutCreateViewStatement(s)
	case *CreateMaterializedViewStatement:
		PutCreateMaterializedViewStatement(s)
	case *RefreshMaterializedViewStatement:
		PutRefreshMaterializedViewStatement(s)
	case *DropStatement:
		releaseDropStatement(s, mode)
	case *TruncateStatement:
		PutTruncateStatement(s)
	case *ShowStatement:
		PutShowStatement(s)
	case *DescribeStatement:
		PutDescribeStatement(s)
	case *ExplainStatement:
		for i := range s.Settings {
			releaseExpression(s.Settings[i].Value, mode)
		}
		releaseExpression(s.ConnectionID, mode)
		releaseStatement(s.Statement, mode)
		s.Settings, s.ConnectionID, s.Statement, s.StructuredOptions = nil, nil, nil, nil
	case *PreparedExecuteStatement:
		putExpressions(s.Args, mode)
		s.Name, s.Args = nil, nil
	case *UnsupportedStatement:
		PutUnsupportedStatement(s)
	case *MySQLReplaceStatement:
		for _, partition := range s.Partitions {
			if partition != nil {
				releaseExpression(partition, mode)
			}
		}
		releaseReplaceStatement(s.ReplaceStatement, mode)
	case *ReplaceStatement:
		releaseReplaceStatement(s, mode)
	case *AlterStatement:
		releaseAlterStatement(s, mode)
	case *SetOperation:
		// Not pooled itself; its operands are. Operand links are cleared,
		// so a second visit releases nothing.
		releaseSetOperationOperands(s, mode)
	case *Values:
		releaseValues(s, mode)
	case *RedshiftUnpivotSource:
		releaseExpression(s.Path, mode)
		s.Path = nil
	case *RedshiftCreateModelStatement:
		s.release(mode)
	case *RedshiftIAMGrantStatement:
		for _, role := range s.Roles {
			releaseExpression(role, mode)
		}
		s.Roles = nil
	case *RedshiftPolicyStatement:
		releaseExpression(s.Using, mode)
		s.Using = nil
	case *CancelStatement:
		releaseExpression(s.Message, mode)
		s.Message = nil
	case *DatashareStatement:
		releaseExpression(s.Recipient, mode)
		releaseExpression(s.OriginAccount, mode)
		releaseExpression(s.OriginNamespace, mode)
		s.Recipient, s.OriginAccount, s.OriginNamespace = nil, nil, nil
	case *ParallelWithStatement:
		for _, stmt := range s.Statements {
			releaseStatement(stmt, mode)
		}
		s.Statements = nil
	case *CallStatement:
		putExpressions(s.Arguments, mode)
		if s.ModelMethod != nil {
			releaseExpression(s.ModelMethod, mode)
		}
		*s = CallStatement{}
	case *SnowflakeShowTablesStatement:
		s.release(mode)
	case *CreateSemanticViewStatement:
		s.release(mode)
	case *FlowStatement:
		for _, step := range s.Steps {
			releaseStatement(step, mode)
		}
		s.Steps = nil
	case *CommentStatement:
		releaseExpression(s.Comment, mode)
		s.Comment = nil
	case *AnonymousProcedureStatement:
		releaseExpression(s.RuntimeVersion, mode)
		releaseExpression(s.Handler, mode)
		putExpressions(s.Packages, mode)
		putExpressions(s.Imports, mode)
		s.RuntimeVersion, s.Handler = nil, nil
		s.Packages, s.Imports = nil, nil
		releaseExpression(s.Body, mode)
		s.Body = nil
		if s.Call != nil {
			releaseStatement(s.Call, mode)
			s.Call = nil
		}
	case *PipeQuery:
		releasePipeQuery(s, mode)
	case *PivotStatement:
		releasePivotStatement(s, mode)
	// Sequence statements are pooled via NewXxx/ReleaseXxx helpers.
	// Without a dispatch here, a CTE or subquery that contained one
	// would silently leak it (the stmt type audit found these three
	// pooled but un-dispatched; see architect review sprint 2).
	case *CreateSequenceStatement:
		ReleaseCreateSequenceStatement(s)
	case *DropSequenceStatement:
		ReleaseDropSequenceStatement(s)
	case *AlterSequenceStatement:
		ReleaseAlterSequenceStatement(s)
		// NOTE: *PragmaStatement is NOT pooled (no sync.Pool declared);
		// intentionally no-op. Same for dml.go's *Select/*Insert/*Update/
		// *Delete (legacy unpooled duplicates) — they'd be GC'd naturally.
		// If those types ever gain pools, add cases here.
	}
}

// GetCreateIndexStatement gets a CreateIndexStatement from the pool.
func GetCreateIndexStatement() *CreateIndexStatement {
	stmt := createIndexStmtPool.Get().(*CreateIndexStatement)
	stmt.Columns = stmt.Columns[:0]
	return stmt
}

// PutCreateIndexStatement returns a CreateIndexStatement to the pool.
// It releases the optional WHERE expression.
func PutCreateIndexStatement(stmt *CreateIndexStatement) {
	if stmt == nil {
		return
	}

	PutExpression(stmt.Where)

	for i := range stmt.Columns {
		PutExpression(stmt.Columns[i].Expr)
		PutExpression(stmt.Columns[i].Language)
		stmt.Columns[i] = IndexColumn{}
	}
	stmt.Columns = stmt.Columns[:0]
	resetCreateIndexExtras(&stmt.CreateIndexExtras, releaseAll)

	stmt.Where = nil
	stmt.Unique = false
	stmt.IfNotExists = false
	stmt.Name = ""
	stmt.Table = ""
	stmt.Using = ""
	stmt.NameQuote = 0
	stmt.nameDots = 0
	stmt.TableQuote = 0
	stmt.tableDots = 0

	createIndexStmtPool.Put(stmt)
}

// GetCreateViewStatement gets a CreateViewStatement from the pool.
func GetCreateViewStatement() *CreateViewStatement {
	stmt := createViewStmtPool.Get().(*CreateViewStatement)
	stmt.Columns = stmt.Columns[:0]
	return stmt
}

// PutCreateViewStatement returns a CreateViewStatement to the pool.
// It recursively releases the nested query statement.
func PutCreateViewStatement(stmt *CreateViewStatement) {
	if stmt == nil {
		return
	}

	// Recursively release the nested SELECT query
	releaseStatement(stmt.Query, releaseAll)

	stmt.OrReplace = false
	stmt.Temporary = false
	stmt.IfNotExists = false
	stmt.Name = ""
	stmt.Columns = stmt.Columns[:0]
	stmt.Query = nil
	stmt.WithOption = ""
	for _, opts := range stmt.ColumnOptions {
		resetTableOptions(opts, releaseAll)
	}
	stmt.ColumnOptions = nil
	resetViewExtras(&stmt.ViewExtras, releaseAll)
	stmt.NameQuote = 0
	stmt.nameDots = 0
	stmt.ColumnQuotes = nil

	stmt.RowAccess = nil
	if stmt.Tags != nil {
		releaseColumnConstraint(stmt.Tags, releaseAll)
		stmt.Tags = nil
	}
	for _, policies := range stmt.ColumnPolicies {
		for i := range policies {
			releaseColumnConstraint(&policies[i], releaseAll)
		}
	}
	stmt.ColumnPolicies = nil
	stmt.ColumnComments = nil
	createViewStmtPool.Put(stmt)
}

// GetCreateMaterializedViewStatement gets a CreateMaterializedViewStatement from the pool.
func GetCreateMaterializedViewStatement() *CreateMaterializedViewStatement {
	stmt := createMaterializedViewStmtPool.Get().(*CreateMaterializedViewStatement)
	stmt.Columns = stmt.Columns[:0]
	return stmt
}

// PutCreateMaterializedViewStatement returns a CreateMaterializedViewStatement to the pool.
// It recursively releases the nested query statement.
func PutCreateMaterializedViewStatement(stmt *CreateMaterializedViewStatement) {
	if stmt == nil {
		return
	}

	// Recursively release the nested SELECT query
	releaseStatement(stmt.Query, releaseAll)

	stmt.IfNotExists = false
	stmt.Name = ""
	stmt.Columns = stmt.Columns[:0]
	stmt.Query = nil
	stmt.WithData = nil
	stmt.Tablespace = ""
	stmt.AccessMethod = nil
	stmt.OrReplace = false
	stmt.CopyGrantsBeforeColumns = false
	releaseExpression(stmt.PartitionExpr, releaseAll)
	stmt.PartitionExpr = nil
	putExpressions(stmt.ClusterBy, releaseAll)
	stmt.ClusterBy = nil
	if stmt.RefreshEvery != nil {
		releaseExpression(stmt.RefreshEvery.Count, releaseAll)
		stmt.RefreshEvery = nil
	}
	resetViewExtras(&stmt.ViewExtras, releaseAll)
	stmt.NameQuote = 0
	stmt.nameDots = 0
	stmt.ColumnQuotes = nil

	createMaterializedViewStmtPool.Put(stmt)
}

// GetRefreshMaterializedViewStatement gets a RefreshMaterializedViewStatement from the pool.
func GetRefreshMaterializedViewStatement() *RefreshMaterializedViewStatement {
	return refreshMaterializedViewStmtPool.Get().(*RefreshMaterializedViewStatement)
}

// PutRefreshMaterializedViewStatement returns a RefreshMaterializedViewStatement to the pool.
func PutRefreshMaterializedViewStatement(stmt *RefreshMaterializedViewStatement) {
	if stmt == nil {
		return
	}

	stmt.Concurrently = false
	stmt.NameQuote, stmt.nameDots = 0, 0
	stmt.Name = ""
	stmt.WithData = nil

	refreshMaterializedViewStmtPool.Put(stmt)
}

// GetDropStatement gets a DropStatement from the pool.
func GetDropStatement() *DropStatement {
	stmt := dropStmtPool.Get().(*DropStatement)
	stmt.Names = stmt.Names[:0]
	return stmt
}

// PutDropStatement returns a DropStatement to the pool.
func PutDropStatement(stmt *DropStatement) {
	releaseDropStatement(stmt, releaseAll)
}

func releaseDropStatement(stmt *DropStatement, mode releaseMode) {
	if stmt == nil {
		return
	}
	if x := stmt.SQLServerIndexes; x != nil {
		for _, target := range x.Targets {
			for _, opt := range target.Options {
				if opt.Placement != nil && opt.Placement.PartitionColumn != nil {
					releaseExpression(opt.Placement.PartitionColumn, mode)
				}
			}
		}
	}

	stmt.Pos = models.Location{}
	stmt.ObjectType = ""
	stmt.IfExists = false
	stmt.Names = stmt.Names[:0]
	stmt.CascadeType = ""
	releaseStatementSettings(&stmt.Settings, releaseAll)
	resetTableOptions(stmt.IndexOptions, releaseAll)
	stmt.IndexOptions = nil
	stmt.DropExtras = DropExtras{}
	stmt.NameQuotes = nil
	stmt.nameDots = nil

	dropStmtPool.Put(stmt)
}

// GetTruncateStatement gets a TruncateStatement from the pool.
func GetTruncateStatement() *TruncateStatement {
	stmt := truncateStmtPool.Get().(*TruncateStatement)
	stmt.Tables = stmt.Tables[:0]
	return stmt
}

// PutTruncateStatement returns a TruncateStatement to the pool.
func PutTruncateStatement(stmt *TruncateStatement) {
	if stmt == nil {
		return
	}

	stmt.Pos = models.Location{}
	stmt.Tables = stmt.Tables[:0]
	stmt.RestartIdentity = false
	stmt.ContinueIdentity = false
	stmt.CascadeType = ""
	stmt.Storage = ""
	stmt.MaterializedView = false
	for _, r := range stmt.Partitions {
		if r.Start != nil {
			releaseExpression(r.Start, releaseAll)
		}
		if r.End != nil {
			releaseExpression(r.End, releaseAll)
		}
	}
	stmt.Partitions = nil
	stmt.TableQuotes = nil
	stmt.tableDots = nil

	truncateStmtPool.Put(stmt)
}

// GetShowStatement gets a ShowStatement from the pool.
func GetShowStatement() *ShowStatement {
	return showStmtPool.Get().(*ShowStatement)
}

// PutShowStatement returns a ShowStatement to the pool.
func PutShowStatement(stmt *ShowStatement) {
	if stmt == nil {
		return
	}

	*stmt = ShowStatement{}
	showStmtPool.Put(stmt)
}

// GetDescribeStatement gets a DescribeStatement from the pool.
func GetDescribeStatement() *DescribeStatement {
	return describeStmtPool.Get().(*DescribeStatement)
}

// PutDescribeStatement returns a DescribeStatement to the pool.
func PutDescribeStatement(stmt *DescribeStatement) {
	if stmt == nil {
		return
	}

	releaseExpression(stmt.Source, releaseAll)
	releaseStatementSettings(&stmt.Settings, releaseAll)
	*stmt = DescribeStatement{}
	describeStmtPool.Put(stmt)
}

// GetUnsupportedStatement gets an UnsupportedStatement from the pool.
func GetUnsupportedStatement() *UnsupportedStatement {
	return unsupportedStmtPool.Get().(*UnsupportedStatement)
}

// PutUnsupportedStatement returns an UnsupportedStatement to the pool.
func PutUnsupportedStatement(stmt *UnsupportedStatement) {
	if stmt == nil {
		return
	}

	stmt.Kind = ""
	stmt.RawSQL = ""

	unsupportedStmtPool.Put(stmt)
}

// GetAlterStatement gets an AlterStatement from the pool.
func GetAlterStatement() *AlterStatement {
	return alterStmtPool.Get().(*AlterStatement)
}

// PutAlterStatement returns an AlterStatement to the pool.
// It zeroes all fields and releases structured partition expressions.
func PutAlterStatement(stmt *AlterStatement) {
	releaseAlterStatement(stmt, releaseAll)
}

func releaseAlterOperation(op *AlterTableOperation, mode releaseMode) {
	if op.SQLServer != nil {
		releaseExpression(op.SQLServer.Mask, mode)
	}
	if op.Constraint != nil && op.Constraint.Tail != nil && op.Constraint.Tail.SQLServer != nil {
		op.Constraint.Tail.release(mode)
	}
	for i := range op.AddedConstraints {
		releaseTableConstraint(&op.AddedConstraints[i], mode)
	}
	if len(op.AddedConstraints) > 0 {
		for _, def := range op.ColumnDefs {
			for i := range def.Constraints {
				releaseColumnConstraint(&def.Constraints[i], mode)
			}
		}
	}
	if op.TableOption != nil {
		putExpressions(op.TableOption.Args, mode)
		putExpressions(op.TableOption.ValueArgs, mode)
		op.TableOption = nil
	}
	op.OfType = nil
	switch op.Type {
	case SetDefaultCollate:
		releaseExpression(op.DefaultValue, mode)
		op.DefaultValue = nil
	case AlterInMemory, AlterFlashbackArchive:
		op.Oracle = nil
	}
	if op.Type == AddProjection && op.Constraint != nil {
		releaseTableConstraint(op.Constraint, mode)
		op.Constraint = nil
	}
	if op.PartitionExpr != nil {
		releaseExpression(op.PartitionExpr, mode)
		op.PartitionExpr = nil
	}
	if x := op.ClickHouse; x != nil {
		releaseStatementSettings(&x.Settings, mode)
		putExpressions(x.Statistics, mode)
		op.ClickHouse = nil
	}
	if op.RedshiftLayout != nil {
		op.RedshiftLayout.release(mode)
		op.RedshiftLayout = nil
	}
	releaseAlterPartitionFields(op, mode)
}

func releaseAlterStatement(stmt *AlterStatement, mode releaseMode) {
	if stmt == nil {
		return
	}
	if len(stmt.Operations) > 0 {
		for _, operation := range stmt.Operations {
			if op, ok := operation.(*AlterTableOperation); ok && op != nil {
				releaseAlterOperation(op, mode)
			}
		}
	} else if op, ok := stmt.Operation.(*AlterTableOperation); ok && op != nil {
		releaseAlterOperation(op, mode)
	} else if op, ok := stmt.Operation.(*AlterRoleOperation); ok && op != nil && op.ClickHouse != nil {
		releaseClickHouseAlterRole(op.ClickHouse, mode)
	}

	stmt.Type = 0
	stmt.Name = ""
	stmt.Operation = nil
	stmt.IfExists = false
	stmt.Only = false
	stmt.InheritStar = false
	stmt.Modifiers = nil
	stmt.OnCluster = ""
	stmt.Wait = ""
	releaseStatementSettings(&stmt.Settings, mode)
	stmt.OutputFormat = nil
	for i := range stmt.Operations {
		stmt.Operations[i] = nil
	}
	stmt.Operations = stmt.Operations[:0]
	stmt.NameQuote = 0
	stmt.nameDots = 0

	alterStmtPool.Put(stmt)
}

// NewCreateSequenceStatement retrieves a CreateSequenceStatement from the pool.
func NewCreateSequenceStatement() *CreateSequenceStatement {
	return createSequencePool.Get().(*CreateSequenceStatement)
}

// ReleaseCreateSequenceStatement returns a CreateSequenceStatement to the pool.
func ReleaseCreateSequenceStatement(s *CreateSequenceStatement) {
	*s = CreateSequenceStatement{} // zero all fields
	createSequencePool.Put(s)
}

// NewDropSequenceStatement retrieves a DropSequenceStatement from the pool.
func NewDropSequenceStatement() *DropSequenceStatement {
	return dropSequencePool.Get().(*DropSequenceStatement)
}

// ReleaseDropSequenceStatement returns a DropSequenceStatement to the pool.
// Always call this with defer after parsing is complete.
func ReleaseDropSequenceStatement(s *DropSequenceStatement) {
	*s = DropSequenceStatement{} // zero all fields
	dropSequencePool.Put(s)
}

// NewAlterSequenceStatement retrieves an AlterSequenceStatement from the pool.
func NewAlterSequenceStatement() *AlterSequenceStatement {
	return alterSequencePool.Get().(*AlterSequenceStatement)
}

// ReleaseAlterSequenceStatement returns an AlterSequenceStatement to the pool.
func ReleaseAlterSequenceStatement(s *AlterSequenceStatement) {
	*s = AlterSequenceStatement{} // zero all fields
	alterSequencePool.Put(s)
}

func init() {
	astrelease.MarkParserBuilt = func(tree any, pooledDraws int) {
		if a, ok := tree.(*AST); ok && a != nil {
			a.setNoPooledDraws(pooledDraws == 0)
		}
	}
	astrelease.ReleaseDropped = releaseDroppedExpression
}
