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

package linter

import (
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Context provides all information needed for linting at multiple levels.
//
// In LintString and its wrappers, AST, Tokens and Nodes results are borrowed
// only for the duration of each Rule.Check call. Rules must not retain them,
// including through a saved Context, context copy, visitor, closure or goroutine.
// Materialize independent values or deep copies and finish asynchronous work
// before Check returns. See Rule.Check for migration guidance. Callers that
// construct a Context themselves retain responsibility for their own resources.
//
// Context is passed to every rule's Check method and contains:
//   - Text level: Raw SQL and line-by-line access
//   - Token level: Tokenization results (if successful)
//   - AST level: Parsed structure (if successful)
//   - Metadata: Filename for reporting
//
// Rules should check if Tokens and AST are nil before using them, as
// tokenization and parsing are best-effort. Text-based rules can run
// even if tokenization fails; token-based rules can run if parsing fails.
//
// Example usage in a rule:
//
//	func (r *MyRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
//	    // Text level (always available)
//	    for lineNum, line := range ctx.Lines {
//	        // Check line content
//	    }
//
//	    // Token level (check availability)
//	    if ctx.Tokens != nil {
//	        for _, tok := range ctx.Tokens {
//	            // Analyze tokens
//	        }
//	    }
//
//	    // AST level (check availability and parse success)
//	    if ctx.AST != nil && ctx.ParseErr == nil {
//	        for _, stmt := range ctx.AST.Statements {
//	            // Analyze AST structure
//	        }
//	    }
//
//	    return violations, nil
//	}
type Context struct {
	// Source SQL content (complete, unmodified)
	SQL string

	// SQL split into lines for line-by-line analysis (preserves original content)
	Lines []string

	// Tokenization results (nil if tokenization failed). In LintString these
	// slices, elements and Word pointers are borrowed until Check returns;
	// shallow token or slice copies do not extend that lifetime.
	Tokens []models.TokenWithSpan

	// Parsing results (nil if parsing failed). In LintString the tree and all
	// reachable nodes are borrowed until Check returns and must not be retained.
	// LintString parses with parser.WithoutStatementChecks, so the Unchecked
	// fields are false; gosqlx validate reports unchecked statements.
	AST *ast.AST

	// Parse error (non-nil if parsing failed, nil if successful or not attempted)
	ParseErr error

	// File metadata for violation reporting
	Filename string

	// nodesCache holds an immutable *nodeCollector snapshot for Nodes(), read and
	// published with atomic pointer operations (no shared lock). A snapshot whose
	// root differs from c.AST is stale. It is an atomic.Value holding a
	// *nodeCollector (a typed nil means empty) rather than
	// atomic.Pointer[nodeCollector] because atomic.Pointer embeds noCopy, and
	// Context is a public struct that callers copy by value (go vet copylocks
	// would then flag every such copy).
	nodesCache atomic.Value
}

// NewContext creates a new linting context from SQL content and filename.
//
// The SQL is split into lines for convenient line-by-line analysis.
// Tokens and AST are initially nil and should be added via WithTokens
// and WithAST if tokenization and parsing succeed.
//
// Parameters:
//   - sql: The SQL content to lint
//   - filename: File path for violation reporting (can be a logical name like "<stdin>")
//
// Returns a new Context ready for rule checking.
func NewContext(sql string, filename string) *Context {
	lines := strings.Split(sql, "\n")

	return &Context{
		SQL:      sql,
		Lines:    lines,
		Filename: filename,
	}
}

// WithTokens adds tokenization results to the context.
//
// This method is called by the linter after successful tokenization.
// Rules can check ctx.Tokens != nil to determine if tokenization succeeded.
//
// Returns the context for method chaining.
func (c *Context) WithTokens(tokens []models.TokenWithSpan) *Context {
	c.Tokens = tokens
	return c
}

// WithAST adds parsing results to the context.
//
// This method is called by the linter after attempting to parse tokens.
// Both successful and failed parses are recorded. Rules should check
// ctx.AST != nil && ctx.ParseErr == nil to ensure usable AST.
//
// Parameters:
//   - astObj: The parsed AST (may be nil or incomplete if parsing failed)
//   - err: Parse error (nil if successful)
//
// Returns the context for method chaining.
func (c *Context) WithAST(astObj *ast.AST, err error) *Context {
	c.AST = astObj
	c.ParseErr = err
	c.nodesCache.Store((*nodeCollector)(nil))
	return c
}

// FindWord returns the position of the first token at or after from whose
// text equals word, ignoring case. AST nodes without a recorded position, such
// as table references, use it to locate their name: from is the position of the
// enclosing statement. It reports false when there are no tokens or no match.
func (c *Context) FindWord(from models.Location, word string) (models.Location, bool) {
	for i := range c.Tokens {
		t := &c.Tokens[i]
		if t.Start.Line < from.Line || (t.Start.Line == from.Line && t.Start.Column < from.Column) {
			continue
		}
		if strings.EqualFold(t.Token.Value, word) {
			return t.Start, true
		}
	}
	return models.Location{}, false
}

// GetLine returns a specific line by number (1-indexed).
//
// This is a convenience method for rules that need to access individual lines
// by line number from violation locations.
//
// Returns the line content, or empty string if line number is out of bounds.
//
// Example:
//
//	line := ctx.GetLine(42)  // Get line 42
//	if strings.TrimSpace(line) == "" {
//	    // Line 42 is blank or whitespace-only
//	}
func (c *Context) GetLine(lineNum int) string {
	if lineNum < 1 || lineNum > len(c.Lines) {
		return ""
	}
	return c.Lines[lineNum-1]
}

// GetLineCount returns the total number of lines in the SQL content.
//
// This is useful for rules that need to check file-level properties
// (e.g., overall structure, ending newlines).
func (c *Context) GetLineCount() int {
	return len(c.Lines)
}

// nodeCollector appends every visited node in preorder; it never prunes.
type nodeCollector struct {
	nodes []ast.Node
	root  *ast.AST // AST the snapshot was built for; a changed c.AST invalidates it
}

// Visit implements ast.Visitor.
func (c *nodeCollector) Visit(n ast.Node) (ast.Visitor, error) {
	if n != nil {
		c.nodes = append(c.nodes, n)
	}
	return c, nil
}

// Nodes returns every node of every AST statement in preorder, matching
// ast.Inspect. The list is built on first use and cached for this Context's AST.
// It is safe to call from several goroutines at once (rules may Check one shared
// Context concurrently) without any process-wide lock; concurrent first calls
// may each walk the tree, and one result is kept. Rules must not mutate the returned slice or the AST. Replacing
// c.AST (directly or via WithAST) invalidates the cache; mutating the tree in
// place does not. Separate Contexts have independent caches. Returns nil when no
// AST is available.
//
// In LintString and its wrappers, the returned slice and its nodes are borrowed
// until the calling Rule.Check returns. Do not save the slice or node aliases,
// including in a visitor or closure; copying the slice does not copy the nodes.
// Join any goroutines using the result before Check returns, and materialize
// independent values or deep copies for later use: LintString clears and
// reuses the list's backing array once the last rule has returned.
func (c *Context) Nodes() []ast.Node {
	if p, _ := c.nodesCache.Load().(*nodeCollector); p != nil && p.root == c.AST {
		return p.nodes
	}

	root := c.AST
	if root == nil {
		c.nodesCache.Store(&nodeCollector{})
		return nil
	}
	// A Visitor instead of an ast.Inspect closure per statement: the walk order
	// is identical and no state is captured by reference. The collector and its
	// buffer come from a pool that LintString refills (see releaseNodes); a
	// Context built by the caller gets a fresh collector, as before pooling.
	col := getNodeCollector()
	col.root = root
	for _, stmt := range root.Statements {
		_ = ast.Walk(col, stmt)
	}
	// Last writer wins; concurrent snapshots have identical contents. The
	// collector is never mutated after this point until releaseNodes takes it
	// out of the cache. A collector that loses the race is left to the GC.
	c.nodesCache.Store(col)
	return col.nodes
}

// Initial capacity of a fresh collector buffer, and the largest buffer
// releaseNodes keeps (a pooled buffer that grew for one huge script is not
// worth holding on to).
const (
	nodeBufInitialCap = 64
	nodeBufMaxPooled  = 1 << 14
)

// nodeCollectorPool recycles Nodes() snapshots between LintString calls. It has
// no New function: an empty pool yields a fresh collector, so a Context that is
// never released allocates exactly what it did before pooling.
var nodeCollectorPool sync.Pool

func getNodeCollector() *nodeCollector {
	if col, ok := nodeCollectorPool.Get().(*nodeCollector); ok {
		return col
	}
	return &nodeCollector{nodes: make([]ast.Node, 0, nodeBufInitialCap)}
}

// releaseNodes returns the cached Nodes() snapshot to the pool and empties the
// cache. LintString calls it after every rule has finished and the AST has
// been released: the node list is borrowed only for the duration of each
// Check, so no rule may still hold it. The buffer is cleared first so the pool
// does not keep pooled AST nodes reachable.
func (c *Context) releaseNodes() {
	col, _ := c.nodesCache.Swap((*nodeCollector)(nil)).(*nodeCollector)
	if col == nil || cap(col.nodes) == 0 || cap(col.nodes) > nodeBufMaxPooled {
		return
	}
	clear(col.nodes)
	col.nodes = col.nodes[:0]
	col.root = nil
	nodeCollectorPool.Put(col)
}
