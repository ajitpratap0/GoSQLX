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

package parser

import (
	"context"
	"errors"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/internal/poolstats"
	"github.com/ajitpratap0/GoSQLX/internal/stackgrow"
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/internal/astrelease"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/token"
)

// ConversionResult holds a preprocessed token stream and optional source-position
// mappings. Callers typically obtain this via ParseFromModelTokensWithPositions and
// pass it to ParseWithPositions.
//
// After the token-type unification (#322) the Tokens field holds
// []models.TokenWithSpan directly; span information is no longer stripped.
type ConversionResult struct {
	Tokens []models.TokenWithSpan
	// Deprecated: PositionMapping is always nil. Position information is now embedded
	// directly in models.TokenWithSpan.Start and .End fields.
	// Scheduled for removal in v2.0.
	PositionMapping []TokenPosition
}

// TokenPosition maps a parser token back to its original source position.
type TokenPosition struct {
	OriginalIndex int
	Start         models.Location
	End           models.Location
	SourceToken   *models.TokenWithSpan
}

// parserPool provides object pooling for Parser instances to reduce allocations.
// This significantly improves performance in high-throughput scenarios.
//
// Pool statistics (v1.6.0 production workloads):
//   - Hit Rate: 95%+ in concurrent environments
//   - Memory Savings: 60-80% reduction vs non-pooled allocation
//   - Allocation Rate: <100 bytes/op for pooled parsing
//
// Usage pattern (MANDATORY):
//
//	parser := parser.GetParser()
//	defer parser.PutParser(parser)  // MUST return to pool
//	ast, err := parser.Parse(tokens)
var parserPool = alignedpool.New(func() any {
	p := &Parser{}
	p.currentToken = &p.eof
	p.resetDialectState()
	return p
})

// GetParser returns a Parser instance from the pool.
// The caller MUST call PutParser when done to return it to the pool.
//
// This function is thread-safe and designed for concurrent use. Each goroutine
// should get its own parser instance from the pool.
//
// Performance: O(1) amortized, <50ns typical latency
//
// Usage:
//
//	parser := parser.GetParser()
//	defer parser.PutParser(parser)  // MANDATORY - prevents resource leaks
//	ast, err := parser.Parse(tokens)
//
// Thread Safety: Safe for concurrent calls - each goroutine gets its own instance.
func GetParser() *Parser {
	poolstats.Parser.Get()
	return parserPool.Get().(*Parser)
}

// PutParser returns a Parser instance to the pool after resetting it.
// This MUST be called after parsing is complete to enable reuse and prevent memory leaks.
//
// The parser is automatically reset before being returned to the pool, clearing all
// internal state (tokens, position, depth, context, position mappings).
//
// Performance: O(1), <30ns typical latency
//
// Usage:
//
//	parser := parser.GetParser()
//	defer parser.PutParser(parser)  // Use defer to ensure cleanup on error paths
//
// Thread Safety: Safe for concurrent calls - operates on independent parser instances.
func PutParser(p *Parser) {
	if p != nil {
		p.Reset()
		parserPool.Put(p)
		poolstats.Parser.Put()
	}
}

// resetDialectState puts the typed dialect and its capability cache into the
// default (dialect.Unknown) state. It is the single initialiser shared by
// NewParser, the pool's New func and Reset, so a pooled default parser and a
// freshly constructed one are state-identical. Allocation-free:
// dialect.Unknown.Capabilities() returns a small struct by value.
func (p *Parser) resetDialectState() {
	p.dialectTyped = dialect.Unknown
	p.capabilitiesCache = dialect.Unknown.Capabilities()
	p.capabilitiesSet = true
	p.rawStringLiterals = false // Unknown.StringEscape() is StringEscapeStrict.
	p.oracleNames = false
	p.flavor = flavorOther
	p.refreshPipesMode()
}

// refreshPipesMode recomputes pipesAsOr from the dialect capabilities and the
// PIPES_AS_CONCAT opt-in. It must run after any change to either input, so
// the expression parser reads a single precomputed bool on its hot path.
func (p *Parser) refreshPipesMode() {
	p.pipesAsOr = p.capabilitiesCache.PipesAsLogicalOr && !p.pipesAsConcat
}

// maxPooledTokenBuf is the largest Parser.tokenBuf capacity (in tokens, about
// 288 KiB at 72 B per token) that Reset keeps for reuse. Larger buffers are
// dropped so one huge query does not pin memory in the parser pool.
const maxPooledTokenBuf = 4096

// Reset clears the parser state for reuse from the pool.
func (p *Parser) Reset() {
	// p.tokens may alias a caller-owned slice (ParseWithPositions) or
	// tokenBuf; drop the reference rather than keeping either alive. Token
	// values are substrings of the caller's input, so any retained token
	// would keep the whole previous SQL string alive while the parser sits
	// in the pool.
	p.tokens = nil
	if cap(p.tokenBuf) > maxPooledTokenBuf {
		p.tokenBuf = nil
	} else {
		// Drop the string/Word references into the previous query text.
		// Only [0:len) needs clearing: tokenBuf[len:cap] is always zero
		// (see preprocess).
		clear(p.tokenBuf)
		p.tokenBuf = p.tokenBuf[:0]
	}
	p.resetScratch()
	if p.tsqlNest != nil {
		p.tsqlNest.reset()
	}
	p.currentPos = 0
	p.implicitEnd = 0
	p.viewEnd, p.viewEndLine = 0, 0
	p.tsqlUnbalanced = nil
	p.openBlockWork = 0
	p.pooledDraws = 0
	p.resetExprDraws()
	p.hasLostDelimiter = false
	p.lent = false
	p.scope = scopeNone
	p.names, p.target = namesEngine, 0
	p.sqliteDefaultDepth = 0
	p.currentToken = &p.eof
	p.depth = 0
	p.ctx = nil
	p.strict = false
	p.pipesAsConcat = false
	p.legacyShapes = false
	p.formFlags = 0
	p.dialect = ""
	// INVARIANT: p.dialectTyped must always equal dialect.Parse(p.dialect).
	// Reset clears both fields in lockstep; see WithDialect for the active path.
	p.resetDialectState()
	p.dmlReturning = false
	p.inConnectBy = false
	p.insertClause = insertClauseNone
}

// currentLocation returns the source location of the current token.
// Span information is embedded directly in models.TokenWithSpan so no
// separate position-mapping slice is required.
func (p *Parser) currentLocation() models.Location {
	if p.currentPos < len(p.tokens) {
		return p.tokens[p.currentPos].Start
	}
	if n := len(p.tokens); n > 0 {
		return p.tokens[n-1].End // the end of the input
	}
	return models.Location{}
}

// firstTokenLocation returns the position of the first positioned token, the
// place input without a statement (a bare terminator) is reported.
func firstTokenLocation(tokens []models.TokenWithSpan) (models.Location, bool) {
	for i := range tokens {
		if tokens[i].Start.Line > 0 {
			return tokens[i].Start, true
		}
	}
	return models.Location{}, false
}

// noStatementLocation is where input that holds no statement is reported when
// only tokens are known (ParseFromModelTokens): its first token, or 1:1. The
// text-based entry points use sqlText.noStatementsError, which falls back to
// the end of the input.
func (p *Parser) noStatementLocation() models.Location {
	if loc, ok := firstTokenLocation(p.tokens); ok {
		return loc
	}
	return models.Location{Line: 1, Column: 1}
}

// MaxRecursionDepth defines the maximum allowed recursion depth for parsing operations.
// This prevents stack overflow from deeply nested expressions, CTEs, or other recursive structures.
//
// DoS Protection: This limit protects against denial-of-service attacks via malicious SQL
// with deeply nested expressions like: (((((...((value))...)))))
//
// Typical Values:
//   - MaxRecursionDepth = 100: Protects against stack exhaustion
//   - Legitimate queries rarely exceed depth of 10-15
//   - Malicious queries can reach thousands without this limit
//
// What counts: every nested level of parentheses, subqueries (including
// derived tables in FROM and JOIN), CTEs, and each prefix operator (unary +
// and -, NOT) adds one level. Chains such as NOT NOT NOT x or - - - 1 are
// therefore limited like nested parentheses.
//
// Error: Exceeding this depth returns goerrors.RecursionDepthLimitError
const MaxRecursionDepth = 100

// Used for fast path checks: tokens with Type set use O(1) switch dispatch.

// Parser represents a SQL parser that converts a stream of tokens into an Abstract Syntax Tree (AST).
//
// The parser implements a recursive descent algorithm with one-token lookahead, supporting
// comprehensive SQL features across multiple database dialects.
//
// Architecture:
//   - Recursive Descent: Top-down parsing with predictive lookahead
//   - Statement Routing: O(1) Type-based dispatch for statement types
//   - Expression Precedence: Handles operator precedence via recursive descent levels
//   - Error Recovery: Provides detailed syntax error messages with position information
//
// Internal State:
//   - tokens: Token stream from the tokenizer (converted to parser tokens)
//   - tokenBuf: Parser-owned scratch buffer holding the preprocessed stream,
//     reused across parses and scrubbed (or dropped when large) by Reset
//   - currentPos: Current position in token stream
//   - currentToken: Pointer to the current token in tokens (or to the per-parser
//     zero EOF sentinel past the end); read-only
//   - depth: Recursion depth counter (DoS protection via MaxRecursionDepth)
//   - ctx: Optional context for cancellation support
//   - positions: Source position mapping for enhanced error reporting
//
// Thread Safety:
//   - NOT thread-safe - each goroutine must use its own parser instance
//   - Use GetParser()/PutParser() to obtain thread-local instances from pool
//   - Parser instances maintain no shared state between calls
//
// Memory Management:
//   - Use GetParser() to obtain from pool
//   - Use defer PutParser() to return to pool (MANDATORY)
//   - Reset() is called automatically by PutParser()
//
// Performance Characteristics:
//   - Throughput: 1.38M+ operations/second sustained
//   - Latency: 347ns average for complex queries
//   - Token Processing: 8M tokens/second
//   - Allocation: <100 bytes/op with object pooling
//
// ParserOption configures optional parser behavior.
type ParserOption func(*Parser)

// WithStrictMode enables strict parsing mode. In strict mode, the parser rejects
// empty statements (e.g., lone semicolons like ";;; SELECT 1 ;;;" will error
// instead of silently discarding empty statements between semicolons).
//
// By default, the parser operates in lenient mode where empty statements are
// silently ignored for backward compatibility.
func WithStrictMode() ParserOption {
	return func(p *Parser) {
		p.strict = true
	}
}

// WithDialect sets the SQL dialect for dialect-aware parsing.
// Supported values: "postgresql", "mysql", "sqlserver", "oracle", "sqlite", etc.
// If not set, defaults to "postgresql" for backward compatibility.
//
// INVARIANT: p.dialectTyped must always equal dialect.Parse(p.dialect).
// This option is the sole supported mutator of the parser's active
// dialect; it assigns both fields in lockstep so Parser.DialectTyped()
// and Parser.Capabilities() remain O(1) for the parser's lifetime.
func WithDialect(newDialect string) ParserOption {
	return func(p *Parser) {
		p.dialectTyped = dialect.Parse(newDialect)
		// Aliases and other casings (pg, MSSQL) resolve to the canonical
		// name, as keywords.ResolveDialect does; an unknown name is kept.
		p.dialect = newDialect
		if p.dialectTyped != dialect.Unknown {
			p.dialect = p.dialectTyped.String()
		}
		p.capabilitiesCache = p.dialectTyped.Capabilities()
		p.capabilitiesSet = true
		p.rawStringLiterals = p.dialectTyped.StringEscape() == dialect.StringEscapeNone
		p.oracleNames = p.dialectTyped == dialect.Oracle
		p.flavor = flavorOf(p.dialectTyped)
		p.refreshPipesMode()
	}
}

// WithStableNameMarks makes the parser record how names were delimited with
// the rules of the releases before the formatter learned the engines' own
// reserved words: no delimiters kept for engine-reserved words, no bare mark
// on keyword aliases, no quotes on a lone double-quoted value, no whole-path
// BigQuery names. Normalize and Fingerprint use it, because stored
// fingerprints must stay byte-identical; do not use it for formatting.
func WithStableNameMarks() ParserOption {
	return func(p *Parser) {
		p.names = namesStable
	}
}

// WithPipesAsConcat mirrors the MySQL / MariaDB PIPES_AS_CONCAT SQL mode:
// || is parsed as string concatenation instead of logical OR.
//
// By default the MySQL and MariaDB dialects parse || as logical OR, with OR
// precedence, and produce the same AST as the OR keyword
// (BinaryExpression{Operator: "OR"}), with PipesOr set so SQL() writes ||
// back. Every other dialect, including the
// default (no dialect), already parses || as concatenation, so this option
// has no effect there. It may be passed before or after WithDialect.
func WithPipesAsConcat() ParserOption {
	return func(p *Parser) {
		p.pipesAsConcat = true
		p.refreshPipesMode()
	}
}

// WithLegacyExpressionShapes makes the parser build the expression trees that
// releases before v1.19 built for a few inputs whose tree was wrong: a '::'
// cast after a JSON or containment operator wraps the whole operation
// (a @> b::t is CAST(a @> b AS t)), a '::' cast after a prefix sign wraps
// the signed operand (-a::int is CAST(-a AS int)), and VALUES inside IN (...)
// or a quantified comparison is read as a function call.
//
// It exists only so the legacy fingerprint (fingerprint.ModeLegacy), whose
// stored values must not change, keeps its normal forms. New code should not
// use it: the default trees match PostgreSQL's grammar.
func WithLegacyExpressionShapes() ParserOption {
	return func(p *Parser) { p.legacyShapes = true }
}

// WithoutStatementChecks skips the comparison of statements kept as written
// (LOAD DATA, SET, ALTER TABLE actions, ...) with the statement forms of the
// dialect. The tree is the same except that the Unchecked fields stay false,
// so AST.UncheckedStatements no longer reports those statements; it still
// reports procedural code. Use it where that report is not needed: the check
// reads each of those statements a second time. The linter uses it.
func WithoutStatementChecks() ParserOption {
	return func(p *Parser) { p.formFlags |= skipStatementChecks }
}

// Dialect returns the SQL dialect configured for this parser.
// Returns "postgresql" if no dialect was explicitly set.
func (p *Parser) Dialect() string {
	if p.dialect == "" {
		return "postgresql"
	}
	return p.dialect
}

// insertClauseKind is the INSERT clause the parser is in (Parser.insertClause).
type insertClauseKind uint8

const (
	insertClauseNone insertClauseKind = iota
	insertClauseValues
	insertClauseOnDuplicate
)

// parseScope is a context that changes how one dialect reads a word
// (Parser.scope). No dialect has two of them, so they share one byte.
type parseScope uint8

const (
	scopeNone      parseScope = iota
	scopeFlowStep             // Snowflake ->> step: FROM $n names an earlier result
	scopeIndexKey             // MySQL functional key part: CAST(... AS type ARRAY)
	scopePLSQL                // PL/SQL routine body, read for Body only: PL/SQL operands
	scopeJSONArray            // PostgreSQL JSON_ARRAY query, followed by FORMAT or RETURNING
)

// flavor names the dialects that the expression levels and the string
// literals ask for again and again.
type flavor uint8

const (
	flavorOther flavor = iota
	flavorBigQuery
	flavorRedshift
	flavorPostgreSQL
	flavorDuckDB
)

func flavorOf(d dialect.Dialect) flavor {
	switch d {
	case dialect.BigQuery:
		return flavorBigQuery
	case dialect.Redshift:
		return flavorRedshift
	case dialect.PostgreSQL:
		return flavorPostgreSQL
	case dialect.DuckDB:
		return flavorDuckDB
	}
	return flavorOther
}

// duckDB reports the DuckDB dialect.
func (p *Parser) duckDB() bool { return p.flavor == flavorDuckDB }

// pgOperators reports DuckDB and PostgreSQL, which share PostgreSQL's
// operator set.
func (p *Parser) pgOperators() bool { return p.flavor >= flavorPostgreSQL }

// bigQueryStrings reports BigQuery, whose strings take its own escapes.
func (p *Parser) bigQueryStrings() bool { return p.flavor == flavorBigQuery }

// Parser is a recursive-descent SQL parser that converts a token stream into an
// Abstract Syntax Tree (AST).
//
// Parser instances are not thread-safe. Each goroutine must use its own instance,
// obtained from the pool via GetParser and returned with PutParser:
//
//	p := parser.GetParser()
//	defer parser.PutParser(p)
//	tree, err := p.ParseFromModelTokens(tokens)
//
// For dialect-aware parsing or strict mode, use NewParser with options, or call
// ApplyOptions on a pooled instance before parsing.
type Parser struct {
	tokens []models.TokenWithSpan
	// tokenBuf is parser-owned scratch holding the preprocessed token stream
	// (see preprocess). It is reused across parses and never exposed to
	// callers. INVARIANT: tokenBuf[len:cap] is always zeroed.
	tokenBuf   []models.TokenWithSpan
	currentPos int
	// currentToken points at p.tokens[currentPos], or at p.eof once the cursor
	// is past the stream. It is a pointer, not a copy, so advance moves 8
	// bytes instead of a 72 B pointerful struct (which cost a GC write barrier
	// per word). The pointee is read-only: tokens are never mutated while
	// parsing, and nothing may write through currentToken (see eof).
	currentToken *models.TokenWithSpan
	depth        int32 // Current recursion depth
	// sqliteDefaultDepth is the expression depth at which a SQLite column
	// DEFAULT leaves NOT NULL to the column (0: none).
	sqliteDefaultDepth int32
	ctx                context.Context // Optional context for cancellation support
	// dialect holds the SQL dialect for dialect-aware parsing as a raw
	// string (default: "" which the string-returning Dialect() method
	// reports as "postgresql" for v1.x backward compatibility).
	//
	// Deprecated: prefer Parser.DialectTyped() / Parser.Capabilities() for
	// new parser code. The string field is retained for v1.x backward
	// compatibility and will be removed in v2.0 in favour of a typed
	// dialect.Dialect field.
	dialect string
	// dialectTyped is the typed mirror of dialect, parsed once at
	// configuration time so that DialectTyped() and Capabilities() are
	// O(1) on the hot path rather than re-running dialect.Parse on every
	// invocation.
	//
	// INVARIANT: dialectTyped must always equal dialect.Parse(dialect).
	// Maintained by WithDialect (the sole mutator) and Reset. Do not set
	// dialect directly; funnel all changes through WithDialect.
	dialectTyped dialect.Dialect
	// capabilitiesCache is the pre-computed capability matrix for
	// dialectTyped. It is refreshed alongside dialectTyped in WithDialect
	// and Reset so that Capabilities() is a single struct-field read.
	capabilitiesCache dialect.Capabilities
	// capabilitiesSet reports whether capabilitiesCache has been populated.
	// It is false only for a zero-value &Parser{} that never went through
	// NewParser, GetParser, Reset or WithDialect; Capabilities() then derives
	// the matrix from dialectTyped so the zero value is a valid parser.
	capabilitiesSet bool
	// dmlReturning is true while parsing an INSERT source query or an
	// UPDATE ... FROM list, where an unquoted RETURNING starts the RETURNING
	// clause and must not be taken as an implicit alias (#610).
	dmlReturning bool
	// insertClause names the INSERT clause being parsed: the rows of
	// INSERT ... VALUES, the one place ClickHouse accepts a map literal
	// {'k': v}, or the assignments of ON DUPLICATE KEY UPDATE, where MySQL
	// and MariaDB read (VALUES(col)) as the function naming the new row
	// rather than as a table value constructor.
	insertClause insertClauseKind
	// inConnectBy is true while parsing a CONNECT BY condition, where PRIOR
	// is a prefix operator binding to its operand (#783).
	inConnectBy bool
	// pipesAsConcat is the PIPES_AS_CONCAT opt-in set by WithPipesAsConcat.
	pipesAsConcat bool
	// legacyShapes is the opt-in set by WithLegacyExpressionShapes.
	legacyShapes bool
	// pipesAsOr is true when || is logical OR: the dialect has
	// Capabilities.PipesAsLogicalOr (MySQL, MariaDB) and pipesAsConcat is
	// unset. Derived by refreshPipesMode; never set it directly.
	pipesAsOr bool
	// rawStringLiterals caches the dialect's string escape mode for each
	// literal, avoiding repeated dialect dispatch on the expression path.
	rawStringLiterals bool
	// flavor caches the dialects whose rules are read for every operand or
	// string. It is one byte: see TestParserSizeClass.
	flavor flavor
	strict bool // Strict mode rejects empty statements
	// oracleNames is set for the Oracle dialect, whose bare names may carry
	// a '#' that NameQuote records (see nameQuoteRelevant). It mirrors
	// dialectTyped == dialect.Oracle as a single bool for the name paths.
	oracleNames      bool
	hasLostDelimiter bool
	// names selects the name-mark rules (see nameRules).
	names nameRules
	// The flags above are grouped after capabilitiesCache (a struct of
	// bools) so they share its last word: Parser stays in the 352-byte size
	// class that NewParser allocates.
	// lostDelimiter is the first position noted by noteLostDelimiter for the
	// tree being built; the tree takes it over when parsing ends.
	lostDelimiter models.Location
	// pooledDraws counts the nodes this parse drew from the ast pools
	// (ast.Get*/ast.New* other than NewAST). The parser reports it to
	// ast.ReleaseAST through astrelease.MarkParserBuilt: a tree with no
	// pooled draws is released in O(1). Every such draw site must call
	// notePooledDraw (TestReleaseDrawnPolicy_ParserCountsDraws enforces it).
	// It is an int32 paired with openBlockWork to keep Parser small.
	pooledDraws int32
	// openBlockWork counts the tokens that block-tracking statement scans
	// examined before running into the end of the input inside an unclosed
	// block. It bounds that wasted work (see utilityStatementEnd); it
	// saturates at math.MaxInt32.
	openBlockWork int32
	// implicitEnd is one more than the token index at which a T-SQL utility
	// statement ended without a ';' because the next statement began there
	// (0: none). See utility_implicit_end.go.
	implicitEnd int32
	// lent is set while p.tokens is a slice lent to the parser (parseLent),
	// which it may write to. It sits here to use the padding.
	lent  bool
	scope parseScope // the dialect-only context being parsed
	// target is the engine a tree is rendered for with namesRetarget. It sits
	// here to use the padding.
	target namequote.Engine
	// formFlags holds the statement-check option and parse annotations.
	formFlags parseFormFlags
	// viewEnd is one more than the index of the token a T-SQL body's token
	// view hides behind an EOF token (0: no view), and viewEndLine is that
	// hidden token's source line. See enterTokenView.
	viewEnd, viewEndLine int32
	// tsqlUnbalanced is the last error raised for an unbalanced T-SQL block
	// (a missing or unmatched END). Block fallback never swallows it.
	tsqlUnbalanced error
	// tsqlNest is scratch shared by the typed T-SQL containers of one
	// outermost block, so nesting costs time linear in the block's length
	// (see tsqlNestState). It is allocated on first use and kept with the
	// pooled parser, so parsers that never meet a T-SQL block stay small.
	tsqlNest *tsqlNestState
	// exprDraws logs the expressions this parse drew from the ast pools
	// (noteExprDraw), so that a parseExpression or parseStatement that fails
	// returns the ones it drew and dropped (releaseDroppedDraws). It is nil
	// until the first draw and a pointer, not a slice, to keep Parser in its
	// size class.
	exprDraws *[]ast.Expression
	// eof is this parser's end-of-input sentinel: always the zero token. It is
	// per parser, not a package variable, so a stray write can neither race
	// across goroutines nor leak into other parsers. Every parse entry point,
	// advance, seek, Reset and Release point currentToken at it when no real
	// token applies, which is also what makes a zero-value &Parser{} usable.
	// Nothing may write through currentToken.
	eof models.TokenWithSpan

	// exprScratch and orderScratch are the list-building stacks described in
	// scratch.go. INVARIANT: [len:cap] is zeroed.
	exprScratch  []ast.Expression
	orderScratch []ast.OrderByExpression
}

// Deprecated: Parse is provided for backward compatibility only and is scheduled for
// removal in v2.0. Use ParseFromModelTokens with a []models.TokenWithSpan slice from
// the tokenizer instead. This shim wraps each token.Token into a zero-span
// models.TokenWithSpan and has no position information.
//
// Parse parses a slice of token.Token into an AST.
//
// This API is preserved for backward compatibility. Prefer ParseFromModelTokens
// which accepts []models.TokenWithSpan directly and preserves span information.
//
// Internally the tokens are wrapped into models.TokenWithSpan (with empty spans)
// and the preprocessing step is applied before parsing.
//
// Thread Safety: NOT thread-safe - use separate parser instances per goroutine.
func (p *Parser) Parse(tokens []token.Token) (*ast.AST, error) {
	// Wrap legacy token.Token into models.TokenWithSpan (spans are zero).
	wrapped := make([]models.TokenWithSpan, len(tokens))
	for i, t := range tokens {
		wrapped[i] = models.WrapToken(models.Token{Type: t.Type, Value: t.Literal})
	}
	// Preprocessing still normalises compound tokens and keyword types.
	return p.parseTokens(p.preprocess(wrapped))
}

// preprocess normalises tokens into the parser-owned tokenBuf and returns it.
// The result is only valid until the next preprocess or Reset on p, so it must
// never be handed to a caller; parse methods are not re-entrant on one Parser.
func (p *Parser) preprocess(tokens []models.TokenWithSpan) []models.TokenWithSpan {
	// Keep tokenBuf[len:cap] zeroed. After Reset len == 0, so this is a no-op
	// on the pooled path; on a parser reused without Reset it scrubs the
	// previous stream so a shorter one cannot leave stale strings in the tail.
	clear(p.tokenBuf)
	p.tokenBuf = preprocessTokensInto(p.tokenBuf, tokens)
	if p.DialectTyped() == dialect.Oracle {
		markOracleExecuteLines(p.tokenBuf, "")
	}
	return p.tokenBuf
}

// parseTokens is the core parsing routine. It takes a preprocessed
// []models.TokenWithSpan (already normalised by preprocessTokens or p.preprocess) and returns
// the parsed AST. Its stackgrow.Reserve call is a backstop for low-level
// callers; see internal/stackgrow for the frame budget.
func (p *Parser) parseTokens(tokens []models.TokenWithSpan) (*ast.AST, error) {
	// Reserve is a no-op after an earlier reservation.
	stackgrow.Reserve()
	p.tokens = tokens
	p.currentPos = 0
	p.implicitEnd = 0
	p.viewEnd, p.viewEndLine = 0, 0
	p.tsqlUnbalanced = nil
	p.openBlockWork = 0
	p.pooledDraws = 0
	p.resetExprDraws()
	p.hasLostDelimiter = false
	p.formFlags &^= postgresExtendedForms | sourceForms
	if len(tokens) > 0 {
		p.currentToken = &tokens[0]
	} else {
		p.currentToken = &p.eof
	}

	// Get a pre-allocated AST from the pool
	result := ast.NewAST()

	// Pre-allocate statements slice based on a reasonable estimate
	estimatedStmts := 1 // Most SQL queries have just one statement
	if len(tokens) > 100 {
		estimatedStmts = 2 // For larger inputs, allocate more
	}
	if cap(result.Statements) < estimatedStmts {
		result.Statements = make([]ast.Statement, 0, estimatedStmts)
	} else {
		result.Statements = result.Statements[:0]
	}
	result.StatementStarts = result.StatementStarts[:0]
	result.StatementEnds = result.StatementEnds[:0]

	// Parse statements using Type (int) comparisons for speed
	for p.currentPos < len(tokens) && !p.isType(models.TokenTypeEOF) {
		// Skip semicolons between statements
		if p.isType(models.TokenTypeSemicolon) {
			if err := p.checkStrictEmptySemicolon(); !p.markExecuteSlash(result) && err != nil {
				ast.ReleaseAST(result)
				return nil, err
			}
			p.advance()
			continue
		}
		if err := p.parseScriptItem(result); err != nil {
			// Clean up the AST on error
			ast.ReleaseAST(result)
			return nil, err
		}
	}

	// Check if we got any statements
	if len(result.Statements) == 0 {
		ast.ReleaseAST(result)
		if err := p.checkStrictEmpty(); err != nil {
			return nil, err
		}
		return nil, goerrors.IncompleteStatementError(p.noStatementLocation(), "")
	}

	if result.ExecuteSlash != nil {
		result.ExecuteSlash = append(result.ExecuteSlash, make([]bool, len(result.Statements)-len(result.ExecuteSlash))...)
		result.ExecuteSlashPositions = append(result.ExecuteSlashPositions, make([]models.Location, len(result.Statements)-len(result.ExecuteSlashPositions))...)
	}
	if p.hasLostDelimiter || p.formFlags&(postgresExtendedForms|sourceForms) != 0 {
		p.writeParseAnnotations(result)
	}
	astrelease.MarkParserBuilt(result, int(p.pooledDraws))
	return result, nil
}

// parseScriptItem parses the T-SQL GO line or the statement at the current
// token, appends it to result and consumes the ';' after a statement; it is
// the loop body of parseTokens and parseContextTokens. In SQL Server a
// statement that ran across a GO line is an error (see batchLineError).
// When no ';' follows, noteStatementEnd decides whether the next token may
// start a statement.
func (p *Parser) parseScriptItem(result *ast.AST) error {
	start := p.currentToken.Start
	if separator, ok := p.parseBatchSeparator(); ok {
		result.Statements = append(result.Statements, separator)
		result.StatementStarts = append(result.StatementStarts, start)
		result.StatementEnds = append(result.StatementEnds, p.tokens[p.currentPos-1].End)
		return nil
	}
	startPos := p.currentPos
	stmt, err := p.parseStatement()
	if err == nil && p.IsSnowflake() && p.isType(models.TokenTypeLongArrow) {
		stmt, err = p.snowflakeFlow(stmt)
	}
	if err == nil && p.dialectTyped.SupportsParallelWith() && p.isType(models.TokenTypeIdentifier) && p.parallelWithAhead() {
		stmt, err = p.parseParallelWith(stmt)
	}
	if err == nil {
		result.Statements = append(result.Statements, stmt)
		result.StatementStarts = append(result.StatementStarts, start)
		p.recordUnicodeIdentifiers(result, startPos, p.currentPos)
	}
	if p.IsSQLServer() { // batchLineError returns err unchanged elsewhere
		_, err = p.batchLineError(startPos, err)
	}
	if err != nil {
		return err
	}
	end := p.tokens[p.currentPos-1].End
	// Optionally consume semicolon after statement
	if p.isType(models.TokenTypeSemicolon) {
		if !p.markExecuteSlash(result) {
			end = p.currentToken.End
		}
		p.advance()
	} else if !p.isType(models.TokenTypeEOF) { // noteStatementEnd has nothing to do at the end
		p.noteStatementEnd()
		if !p.requiresTerminator(result.Statements[len(result.Statements)-1]) {
			markUnterminated(result)
		}
	}
	result.StatementEnds = append(result.StatementEnds, end)
	return nil
}

// markUnterminated marks the last statement of result as not followed by
// ";" (ast.AST.MarkUnterminated).
func markUnterminated(result *ast.AST) {
	result.MarkUnterminated(len(result.Statements) - 1)
}

// requiresTerminator reports whether stmt is written with ";" even when the
// source left it out before the next statement, so it is never marked
// unterminated (ast.AST.MarkUnterminated, ast.BlockStatement.Unterminated). That
// holds for a SQL Server MERGE: SQL Server rejects a MERGE that no ";" ends
// (error 10713), also before END, so the source was invalid there and the
// formatted output must not keep the omission.
func (p *Parser) requiresTerminator(stmt ast.Statement) bool {
	if !p.IsSQLServer() {
		return false
	}
	switch s := stmt.(type) {
	case *ast.MergeStatement:
		return true
	case *ast.UtilityStatement:
		return s != nil && s.Kind == "MERGE"
	}
	return false
}

// ParseFromModelTokens parses tokenizer output ([]models.TokenWithSpan) directly into an AST.
//
// This is the preferred entry point for parsing SQL. It accepts the output of the
// tokenizer directly without any conversion step. Span information is preserved
// throughout parsing and is available for error reporting.
//
// Issue #322: token_conversion.go has been removed; preprocessing is now a
// lightweight normalisation step that works entirely with models.TokenWithSpan.
func (p *Parser) ParseFromModelTokens(tokens []models.TokenWithSpan) (*ast.AST, error) {
	return p.parseTokens(p.preprocess(tokens))
}

// ParseFromModelTokensWithPositions is identical to ParseFromModelTokens.
// Position information is embedded in every models.TokenWithSpan.
//
// Deprecated: Use ParseFromModelTokens directly. Scheduled for removal in v2.0.
func (p *Parser) ParseFromModelTokensWithPositions(tokens []models.TokenWithSpan) (*ast.AST, error) {
	return p.ParseFromModelTokens(tokens)
}

// ParseContextFromModelTokens parses tokenizer output with context support for cancellation.
func (p *Parser) ParseContextFromModelTokens(ctx context.Context, tokens []models.TokenWithSpan) (*ast.AST, error) {
	return p.parseContextTokens(ctx, p.preprocess(tokens))
}

// ParseWithPositions parses tokens with position tracking for enhanced error reporting.
//
// ParseWithPositions parses a ConversionResult into an AST.
// Since models.TokenWithSpan already embeds span/position information,
// this is now a thin wrapper around parseTokens - no separate conversion step needed.
//
// Thread Safety: NOT thread-safe - use separate parser instances per goroutine.
func (p *Parser) ParseWithPositions(result *ConversionResult) (*ast.AST, error) {
	return p.parseTokens(result.Tokens)
}

// ParseContext parses tokens into an AST with context support for cancellation and timeouts.
//
// This method enables graceful cancellation of long-running parsing operations by checking
// the context at strategic points (statement boundaries and expression starts). The parser
// checks context.Err() approximately every 10-20 operations, balancing responsiveness with overhead.
//
// Parameters:
//   - ctx: Context for cancellation and timeout control
//   - tokens: Slice of parser tokens to parse
//
// Returns:
//   - *ast.AST: Parsed Abstract Syntax Tree if successful
//   - error: Parsing error, context.Canceled, or context.DeadlineExceeded
//
// Context Checking Strategy:
//   - Checked before each statement parsing
//   - Checked at the start of parseExpression (recursive)
//   - Overhead: ~2% vs non-context parsing
//   - Cancellation latency: <100μs typical
//
// Use Cases:
//   - Long-running parsing operations that need to be cancellable
//   - Implementing timeouts for parsing (prevent hanging on malicious input)
//   - Graceful shutdown scenarios in server applications
//   - User-initiated cancellation in interactive tools
//
// Error Handling:
//   - Returns context.Canceled when ctx.Done() is closed
//   - Returns context.DeadlineExceeded when timeout expires
//   - Cleans up partial AST on cancellation (no memory leaks)
//
// Usage with Timeout:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
//	defer cancel()
//
//	parser := parser.GetParser()
//	defer parser.PutParser(parser)
//
//	ast, err := parser.ParseContext(ctx, tokens)
//	if err != nil {
//	    if errors.Is(err, context.DeadlineExceeded) {
//	        log.Println("Parsing timeout exceeded")
//	    } else if errors.Is(err, context.Canceled) {
//	        log.Println("Parsing was cancelled")
//	    } else {
//	        log.Printf("Parse error: %v", err)
//	    }
//	    return
//	}
//	defer ast.ReleaseAST(ast)
//
// Usage with Cancellation:
//
//	ctx, cancel := context.WithCancel(context.Background())
//	defer cancel()
//
//	// Cancel from another goroutine based on user action
//	go func() {
//	    <-userCancelSignal
//	    cancel()
//	}()
//
//	ast, err := parser.ParseContext(ctx, tokens)
//	// Check for context.Canceled error
//
// Performance Impact:
//   - Adds ~2% overhead vs Parse() due to context checking
//   - Average: ~354ns for complex queries (vs 347ns for Parse)
//   - Negligible impact on modern CPUs with branch prediction
//
// Thread Safety: NOT thread-safe - use separate parser instances per goroutine.
// ParseContext parses a slice of token.Token with context support (backward compat shim).
// For new code prefer ParseContextFromModelTokens.
func (p *Parser) ParseContext(ctx context.Context, tokens []token.Token) (*ast.AST, error) {
	// Wrap legacy token.Token into models.TokenWithSpan.
	wrapped := make([]models.TokenWithSpan, len(tokens))
	for i, t := range tokens {
		wrapped[i] = models.WrapToken(models.Token{Type: t.Type, Value: t.Literal})
	}
	return p.parseContextTokens(ctx, p.preprocess(wrapped))
}

// parseContextTokens is the core context-aware parsing routine. It takes
// a preprocessed []models.TokenWithSpan and respects ctx for cancellation.
// Its stackgrow.Reserve call is a backstop for low-level callers.
func (p *Parser) parseContextTokens(ctx context.Context, tokens []models.TokenWithSpan) (*ast.AST, error) {
	// Reserve is a no-op after an earlier reservation.
	stackgrow.Reserve()
	// Check context before starting
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Store context for use during parsing
	p.ctx = ctx
	defer func() { p.ctx = nil }() // Clear context when done

	p.tokens = tokens
	p.currentPos = 0
	p.implicitEnd = 0
	p.viewEnd, p.viewEndLine = 0, 0
	p.tsqlUnbalanced = nil
	p.openBlockWork = 0
	p.pooledDraws = 0
	p.resetExprDraws()
	p.hasLostDelimiter = false
	p.formFlags &^= postgresExtendedForms | sourceForms
	if len(tokens) > 0 {
		p.currentToken = &tokens[0]
	} else {
		p.currentToken = &p.eof
	}

	// Get a pre-allocated AST from the pool
	result := ast.NewAST()

	// Pre-allocate statements slice based on a reasonable estimate
	estimatedStmts := 1 // Most SQL queries have just one statement
	if len(tokens) > 100 {
		estimatedStmts = 2 // For larger inputs, allocate more
	}
	if cap(result.Statements) < estimatedStmts {
		result.Statements = make([]ast.Statement, 0, estimatedStmts)
	} else {
		result.Statements = result.Statements[:0]
	}
	result.StatementStarts = result.StatementStarts[:0]
	result.StatementEnds = result.StatementEnds[:0]

	// Parse statements using Type (int) comparisons for speed
	for p.currentPos < len(tokens) && !p.isType(models.TokenTypeEOF) {
		// Check context before each statement
		if err := ctx.Err(); err != nil {
			// Clean up the AST on error
			ast.ReleaseAST(result)
			// Context cancellation is not a parsing error; return the context error
			// directly so callers can use errors.Is(err, context.Canceled/DeadlineExceeded).
			return nil, err
		}

		// Skip semicolons between statements
		if p.isType(models.TokenTypeSemicolon) {
			p.markExecuteSlash(result)
			p.advance()
			continue
		}
		if err := p.parseScriptItem(result); err != nil {
			// Clean up the AST on error
			ast.ReleaseAST(result)
			return nil, err
		}
	}

	// Check if we got any statements
	if len(result.Statements) == 0 {
		ast.ReleaseAST(result)
		return nil, goerrors.IncompleteStatementError(p.currentLocation(), "")
	}

	if result.ExecuteSlash != nil {
		result.ExecuteSlash = append(result.ExecuteSlash, make([]bool, len(result.Statements)-len(result.ExecuteSlash))...)
		result.ExecuteSlashPositions = append(result.ExecuteSlashPositions, make([]models.Location, len(result.Statements)-len(result.ExecuteSlashPositions))...)
	}
	if p.hasLostDelimiter || p.formFlags&(postgresExtendedForms|sourceForms) != 0 {
		p.writeParseAnnotations(result)
	}
	astrelease.MarkParserBuilt(result, int(p.pooledDraws))
	return result, nil
}

// notePooledDraw records one node drawn from an ast pool; see Parser.pooledDraws.
func (p *Parser) notePooledDraw() { p.pooledDraws++ }

// noteExprDraw records e, an expression just drawn from an ast pool, as
// notePooledDraw does, and logs it in exprDraws.
func (p *Parser) noteExprDraw(e ast.Expression) {
	p.pooledDraws++
	if p.exprDraws == nil {
		p.exprDraws = new([]ast.Expression)
	}
	*p.exprDraws = append(*p.exprDraws, e)
}

// exprDrawMark returns the position in exprDraws that releaseDroppedDraws
// releases back to.
func (p *Parser) exprDrawMark() int {
	if p.exprDraws == nil {
		return 0
	}
	return len(*p.exprDraws)
}

// releaseDroppedDraws returns to their pools the expressions drawn since
// mark. The caller guarantees they were dropped: the parse that drew them
// failed and nothing holds them. Each is released alone (see
// astrelease.ReleaseDropped), so one nested in another is not released twice.
func (p *Parser) releaseDroppedDraws(mark int) {
	if p.exprDraws == nil || len(*p.exprDraws) <= mark {
		return
	}
	draws := *p.exprDraws
	for _, e := range draws[mark:] {
		astrelease.ReleaseDropped(e)
	}
	clear(draws[mark:])
	*p.exprDraws = draws[:mark]
}

// resetExprDraws empties exprDraws without releasing anything: the
// expressions logged by a finished parse belong to its tree or are garbage.
// Like the scratch stacks, an oversized backing array is dropped, so that one
// huge query does not pin memory in the parser pool. The capacity is checked
// even when the log is empty: a failed parse leaves it so, at full capacity.
func (p *Parser) resetExprDraws() {
	if p.exprDraws != nil && cap(*p.exprDraws) != 0 {
		*p.exprDraws = resetScratchSlice(*p.exprDraws)
	}
}

// releaseStatements releases parsed statements that the parse discards. The
// release returns their pooled expressions too, so the draw log, which may
// still name them, is emptied: an enclosing statement that fails later must
// not release them again. Dropping the other entries only leaves those nodes
// to the garbage collector.
func (p *Parser) releaseStatements(stmts []ast.Statement) {
	if len(stmts) == 0 {
		return
	}
	ast.ReleaseStatements(stmts)
	p.resetExprDraws()
}

// Release releases any resources held by the parser
func (p *Parser) Release() {
	// Reset internal state to avoid memory leaks
	p.tokens = nil
	p.tokenBuf = nil
	p.currentPos = 0
	p.currentToken = &p.eof
	p.depth = 0
	p.ctx = nil
	p.resetExprDraws()
}

// parseStatement parses a single SQL statement using O(1) Type-based dispatch.
//
// This is the statement routing function that examines the current token and dispatches
// to the appropriate specialized parser based on the statement type. It uses O(1) switch
// dispatch on Type (integer enum) which compiles to a jump table for optimal performance.
//
// Performance Optimization:
//   - Fast Path: O(1) Type switch (~0.24ns per comparison)
//   - Fallback: String-based matching for tokens without Type (~3.4ns)
//   - Jump Table: Compiler generates jump table for switch on integers
//   - 14x Faster: Type vs string comparison on hot paths
//
// Supported Statement Types:
//
// DML (Data Manipulation):
//   - SELECT: Query with joins, subqueries, window functions, CTEs
//   - INSERT: Insert with VALUES, column list, RETURNING
//   - UPDATE: Update with SET, WHERE, RETURNING
//   - DELETE: Delete with WHERE, RETURNING
//   - MERGE: SQL:2003 MERGE with MATCHED/NOT MATCHED
//
// DDL (Data Definition):
//   - CREATE: TABLE, VIEW, MATERIALIZED VIEW, INDEX
//   - ALTER: ALTER TABLE for column and constraint modifications
//   - DROP: Drop objects with CASCADE/RESTRICT
//   - TRUNCATE: TRUNCATE TABLE with identity options
//   - REFRESH: REFRESH MATERIALIZED VIEW
//
// Advanced:
//   - WITH: Common Table Expressions (CTEs) with recursive support
//   - Set Operations: UNION, EXCEPT, INTERSECT (via parseSelectWithSetOperations)
//
// Returns:
//   - ast.Statement: Parsed statement node (specific type depends on SQL)
//   - error: Syntax error if statement is invalid or unsupported
//
// Error Handling:
//   - Returns expectedError("statement") if token is not a statement keyword
//   - Returns specific parse errors from statement-specific parsers
//   - Checks context for cancellation if ctx is set
//
// Context Checking:
//   - Checks p.ctx.Err() before parsing to enable cancellation
//   - Fast path: nil check + atomic read
//   - Overhead: <5ns when context is set
//
// Thread Safety: NOT thread-safe - operates on parser instance state.
//
// It is also the boundary that returns dropped pooled expressions: when a
// statement fails, wherever in it that happens, nothing holds what it drew,
// so its draws go back to their pools (see releaseDroppedDraws). Statement
// parsers need no cleanup of their own, whichever expression entry point they
// call, unless they release parsed nodes themselves (see releaseStatements).
func (p *Parser) parseStatement() (ast.Statement, error) {
	mark := p.exprDrawMark()
	stmt, err := p.dispatchStatement()
	if err != nil {
		p.releaseDroppedDraws(mark)
		return nil, err
	}
	return stmt, nil
}

// warehouseStatement parses the statements whose opening words are special to
// BigQuery, Snowflake or Redshift. It returns nil and no error, with nothing
// consumed, when the statement is none of them.
func (p *Parser) warehouseStatement() (ast.Statement, error) {
	switch p.dialectTyped {
	case dialect.Redshift:
		return p.redshiftStatement()
	case dialect.BigQuery:
		if p.isUnquotedWord("UNDROP") && p.peekValueIs(1, "SCHEMA") {
			return p.parseBigQueryUndrop()
		}
		if p.isUnquotedWord("EXPORT") && p.wordAt(1) == "MODEL" {
			p.advance()
			return p.parseBigQueryModel(true)
		}
		return p.bigQueryScriptStatement()
	case dialect.Snowflake:
		if p.isUnquotedWord("RM") {
			return p.parseAdministrativeUtility("RM", p.currentPos, p.currentPos+1)
		}
		if p.isType(models.TokenTypeWith) && p.peekValueIs(2, "AS") && p.peekValueIs(3, "PROCEDURE") {
			return p.snowflakeProcedure()
		}
		if p.isUnquotedWord("COMMENT") && p.peekValueIs(1, "IF") {
			return p.snowflakeComment()
		}
	}
	return nil, nil
}

// dispatchStatement is parseStatement without the draw cleanup.
func (p *Parser) dispatchStatement() (ast.Statement, error) {
	// Check context if available
	if p.ctx != nil {
		if err := p.ctx.Err(); err != nil {
			// Context cancellation is not a parsing error; return the context error
			// directly so callers can use errors.Is(err, context.Canceled/DeadlineExceeded).
			return nil, err
		}
	}

	if p.duckDB() {
		if stmt, ok, err := p.parseDuckDBStatement(); ok {
			return stmt, err
		}
	}

	// Statements one dialect alone starts this way. SELECT never does.
	if !p.isType(models.TokenTypeSelect) && (p.IsBigQuery() || p.IsSnowflake() || p.IsRedshift()) {
		if stmt, err := p.warehouseStatement(); stmt != nil || err != nil {
			return stmt, err
		}
	}
	// O(1) switch dispatch on Token.Type (compiles to jump table).
	// All tokens are normalized at parse entry so Type is always set.
	switch p.currentToken.Token.Type {
	case models.TokenTypeWith:
		stmt, err := p.parseWithStatement()
		if err != nil {
			return nil, err
		}
		// ClickHouse trailing SETTINGS after a query with a WITH clause.
		if p.dialect == string(keywords.DialectClickHouse) && p.isTokenMatch("SETTINGS") {
			switch stmt.(type) {
			case *ast.SelectStatement, *ast.SetOperation:
				if err := p.parseTrailingSelectSettings(stmt); err != nil {
					return nil, err
				}
			}
		}
		return stmt, nil
	case models.TokenTypeSelect:
		stmtPos := p.currentLocation()
		p.advance()
		stmt, err := p.parseSelectWithSetOperations()
		if err != nil {
			return nil, err
		}
		if ss, ok := stmt.(*ast.SelectStatement); ok {
			if ss.Pos.IsZero() {
				ss.Pos = stmtPos
			}
		}
		// ClickHouse trailing SETTINGS k = v [, k = v]... on SELECT; stored on
		// the (rightmost) SelectStatement (#600).
		if p.dialect == string(keywords.DialectClickHouse) && p.isTokenMatch("SETTINGS") {
			if err := p.parseTrailingSelectSettings(stmt); err != nil {
				return nil, err
			}
		}
		return stmt, nil
	case models.TokenTypeFrom:
		if !p.isFromQueryStart() {
			return nil, p.expectedError("statement")
		}
		return p.parseFromQuery()
	case models.TokenTypeTable:
		if p.dialectTyped.SupportsTableQuery(true) {
			return p.parseMySQLMariaDBTableQuery(true)
		}
		if p.mysqlMariaDBTableFileTailAhead() && !p.anyEngine() {
			return nil, p.expectedError("TABLE query without INTO OUTFILE or INTO DUMPFILE")
		}
	case models.TokenTypeLParen:
		// Parenthesized query expression: (SELECT 1) UNION (SELECT 2),
		// (SELECT 1) ORDER BY 1. Any other "(" keeps the generic error.
		switch p.peekToken().Token.Type {
		case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeLParen:
		case models.TokenTypeTable:
			if !p.dialectTyped.SupportsTableQuery(false) && !(p.duckDB() && p.isQueryWordAt(1)) {
				return nil, p.expectedError("statement")
			}
		case models.TokenTypeValues:
			// (VALUES (1), (2)): PostgreSQL 17, MariaDB 11 and MySQL 8.4
			// (with ROW(...) rows) run a parenthesized table value
			// constructor as a statement; SQLite and SQL Server reject it.
			if !p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.MySQL, dialect.MariaDB, dialect.DuckDB) {
				return nil, p.expectedError("statement")
			}
		case models.TokenTypeFrom:
			if !p.fromQueryAllowed() {
				return nil, p.expectedError("statement")
			}
		default:
			if p.duckDB() && p.isQueryWordAt(1) {
				break
			}
			return nil, p.expectedError("statement")
		}
		stmtPos := p.currentLocation()
		q, err := p.parseParenthesizedQuery("SELECT in parenthesized query")
		if err != nil {
			return nil, err
		}
		stmt, err := p.parseSetOperationChain(q, true)
		if err != nil {
			return nil, err
		}
		if ss, ok := stmt.(*ast.SelectStatement); ok {
			// The statement starts at "(", not at the inner SELECT that
			// parseSelectStatement positioned.
			ss.Pos = stmtPos
			if p.dialectTyped == dialect.ClickHouse && (p.isSettingsKeyword() || p.isFormatClauseStart()) {
				return ss, p.clickHouseParenSelectTail(ss)
			}
		}
		return stmt, nil
	case models.TokenTypeValues:
		// Stand-alone table value constructor: VALUES (1, 'a'), (2, 'b'),
		// optionally combined with set operations.
		v, err := p.parseValuesQuery()
		if err != nil {
			return nil, err
		}
		stmt, err := p.parseSetOperationChain(v, false)
		if err != nil {
			return nil, err
		}
		return stmt, p.attachValuesTail(v, stmt)
	case models.TokenTypeInsert:
		stmtPos := p.currentLocation()
		p.advance()
		stmt, err := p.parseInsertStatement()
		if err != nil {
			return nil, err
		}
		if is, ok := stmt.(*ast.InsertStatement); ok {
			if is.Pos.IsZero() {
				is.Pos = stmtPos
			}
		}
		return stmt, nil
	case models.TokenTypeUpdate:
		// SQL Server UPDATE STATISTICS table [index | (stats, ...)] [WITH ...]
		// is a maintenance command, not a DML statement.
		if p.dialect == string(keywords.DialectSQLServer) && p.atStatementBoundary() &&
			p.utilityWord(p.currentPos+1) == "STATISTICS" {
			stmt, _, err := p.parseVerbatimStatement("UPDATE STATISTICS")
			return stmt, err
		}
		stmtPos := p.currentLocation()
		p.advance()
		stmt, err := p.parseUpdateStatement()
		if err != nil {
			return nil, err
		}
		if us, ok := stmt.(*ast.UpdateStatement); ok {
			if us.Pos.IsZero() {
				us.Pos = stmtPos
			}
		}
		return stmt, nil
	case models.TokenTypeDelete:
		stmtPos := p.currentLocation()
		p.advance()
		stmt, err := p.parseDeleteStatement()
		if err != nil {
			return nil, err
		}
		if ds, ok := stmt.(*ast.DeleteStatement); ok {
			if ds.Pos.IsZero() {
				ds.Pos = stmtPos
			}
		}
		return stmt, nil
	case models.TokenTypeAlter:
		stmtPos := p.currentLocation()
		p.advance()
		// MariaDB: ALTER SEQUENCE [IF EXISTS] name [options...]
		if p.isMariaDB() && p.isTokenMatch("SEQUENCE") {
			p.advance() // Consume SEQUENCE
			stmt, err := p.parseAlterSequenceStatement()
			if err != nil {
				return nil, err
			}
			if stmt.Pos.IsZero() {
				stmt.Pos = stmtPos
			}
			return stmt, nil
		}
		return p.parseAlterTableStmt()
	case models.TokenTypeMerge:
		p.advance()
		return p.parseMergeStatement()
	case models.TokenTypeCreate:
		p.advance()
		return p.parseCreateStatement()
	case models.TokenTypeDrop:
		stmtPos := p.currentLocation()
		p.advance()
		// MariaDB: DROP SEQUENCE [IF EXISTS | IF NOT EXISTS] name
		if p.isMariaDB() && p.isTokenMatch("SEQUENCE") {
			p.advance() // Consume SEQUENCE
			stmt, err := p.parseDropSequenceStatement()
			if err != nil {
				return nil, err
			}
			if stmt.Pos.IsZero() {
				stmt.Pos = stmtPos
			}
			return stmt, nil
		}
		stmt, err := p.parseDropStatement()
		if err != nil {
			return nil, err
		}
		if ds, ok := stmt.(*ast.DropStatement); ok && ds.Pos.IsZero() {
			ds.Pos = stmtPos
		}
		return stmt, nil
	case models.TokenTypeRefresh:
		p.advance()
		return p.parseRefreshStatement()
	case models.TokenTypeTruncate:
		stmtPos := p.currentLocation()
		p.advance()
		ts, err := p.parseTruncateStatement()
		if err != nil {
			return nil, err
		}
		if ts.Pos.IsZero() {
			ts.Pos = stmtPos
		}
		return ts, nil
	case models.TokenTypeShow:
		return p.parseShowOrUtility()
	case models.TokenTypeDescribe, models.TokenTypeExplain, models.TokenTypeDesc:
		// DESC is the ORDER-BY sort-direction token but also a synonym for
		// DESCRIBE at statement position (Oracle, Snowflake, MySQL).
		keyword := strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		return p.parseDescribeStatement(keyword)
	case models.TokenTypeReplace:
		p.advance()
		return p.parseReplaceStatement()
	case models.TokenTypeKeyword:
		// Handle keyword-type tokens that have dedicated parsers.
		// PRAGMA is a SQLite statement keyword tokenized as TokenTypeKeyword
		// when the SQLite dialect keyword set is active.
		if strings.EqualFold(p.currentToken.Token.Value, "PRAGMA") && p.alterDialect(dialectSQLite) {
			p.advance()
			return p.parsePragmaStatement()
		}
		// Snowflake stage operations may arrive as keyword tokens depending on
		// the active keyword table (LIST, COPY, etc. can be registered).
		if p.dialect == string(keywords.DialectSnowflake) {
			upper := strings.ToUpper(p.currentToken.Token.Value)
			switch upper {
			case "COPY", "PUT", "GET", "LIST", "REMOVE", "LS":
				return p.parseSnowflakeStageStatement(upper)
			}
		}
	case models.TokenTypeIdentifier:
		// PRAGMA may be tokenized as IDENTIFIER when no dialect-specific keyword
		// set is active (e.g. when using the default PostgreSQL tokenizer dialect).
		// Support it as a statement keyword regardless of tokenizer dialect;
		// only SQLite (and a parser without a dialect) has the statement.
		if strings.EqualFold(p.currentToken.Token.Value, "PRAGMA") && p.alterDialect(dialectSQLite) {
			p.advance()
			return p.parsePragmaStatement()
		}
		// Snowflake stage operations: COPY INTO, PUT, GET, LIST, REMOVE.
		// All tokenize as identifiers; parse-only stubs that consume the
		// rest of the statement body.
		if p.dialect == string(keywords.DialectSnowflake) {
			upper := strings.ToUpper(p.currentToken.Token.Value)
			switch upper {
			case "COPY", "PUT", "GET", "LIST", "REMOVE", "LS":
				return p.parseSnowflakeStageStatement(upper)
			}
		}
	}
	if p.isMySQLFamily() {
		if stmt, err := p.mysqlStandalone(); stmt != nil || err != nil {
			return stmt, err
		}
	}
	if (p.isUnquotedWord("GRANT") || p.isUnquotedWord("REVOKE")) && p.peekValueIs(1, "USAGE") && p.peekValueIs(2, "ON") && p.peekValueIs(3, "DATASHARE") {
		return nil, p.expectedError("Redshift for DATASHARE")
	}
	if stmt, err := p.parseSQLServerCommand(); stmt != nil || err != nil {
		return stmt, err
	}
	// Utility statements (BEGIN, COMMIT, SET, USE, CALL, GRANT, ...) are
	// dispatched by value, after every typed statement has been ruled out.
	if stmt, ok, err := p.parseUtilityStatement(); ok {
		return stmt, err
	}
	return nil, p.expectedError("statement")
}

// parseSnowflakeStageStatement parses Snowflake stage operations:
//
//	COPY INTO <target> FROM <source> [options]
//	PUT file://<path> @<stage>
//	GET @<stage> file://<path>
//	LIST @<stage>   (or LS)
//	REMOVE @<stage>/<path>
//
// The statement is kept verbatim as a UtilityStatement tagged with the
// operation kind; its text re-parses to the same statement.
func (p *Parser) parseSnowflakeStageStatement(kind string) (ast.Statement, error) {
	stmt, _, err := p.parseVerbatimStatement(kind)
	return stmt, err
}

// NewParser creates a new parser with optional configuration.
func NewParser(opts ...ParserOption) *Parser {
	p := &Parser{}
	p.currentToken = &p.eof
	p.resetDialectState()
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// ApplyOptions applies parser options to configure behavior.
func (p *Parser) ApplyOptions(opts ...ParserOption) {
	for _, opt := range opts {
		opt(p)
	}
}

// checkStrictEmpty returns an error if strict mode is enabled and no statements were parsed.
// This consolidates the repeated strict empty-statement check pattern.
func (p *Parser) checkStrictEmpty() error {
	if p.strict {
		return goerrors.InvalidSyntaxError(
			"empty statement not allowed in strict mode",
			p.currentLocation(),
			"",
		).WithHint("provide at least one SQL statement")
	}
	return nil
}

// checkStrictEmptySemicolon returns an error if strict mode is enabled and a bare semicolon is encountered.
func (p *Parser) checkStrictEmptySemicolon() error {
	if p.strict {
		return goerrors.InvalidSyntaxError(
			"empty statement not allowed in strict mode",
			p.currentLocation(),
			"",
		).WithHint("remove extra semicolons or disable strict mode")
	}
	return nil
}

// advance moves to the next token
func (p *Parser) advance() {
	p.currentPos++
	if p.currentPos < len(p.tokens) {
		p.currentToken = &p.tokens[p.currentPos]
	} else {
		p.currentToken = &p.eof // EOF sentinel
	}
}

// peekToken returns the next token without advancing the parser position.
// Returns an empty TokenWithSpan if at the end of input.
//
// The result points into p.tokens (or at the parser's zero EOF sentinel) and
// is read-only.
func (p *Parser) peekToken() *models.TokenWithSpan {
	nextPos := p.currentPos + 1
	if nextPos < len(p.tokens) {
		return &p.tokens[nextPos]
	}
	return &p.eof
}

// =============================================================================
// Type-based Helper Methods (Fast Int Comparisons)
// =============================================================================
// These methods use int-based Type comparisons which are significantly
// faster than string comparisons (~0.24ns vs ~3.4ns). Use these for hot paths.
// They include fallback to string-based Type comparison for backward compatibility
// with tests that create tokens directly without setting Type.

// isType checks if the current token's Type matches the expected type.
// Pure integer comparison - no string fallback.
func (p *Parser) isType(expected models.TokenType) bool {
	return p.currentToken.Token.Type == expected
}

// matchType checks if the current token's Type matches the expected type and advances if so.
func (p *Parser) matchType(expected models.TokenType) bool {
	if p.currentToken.Token.Type == expected {
		p.advance()
		return true
	}
	return false
}

// isAnyType checks if the current token's Type matches any of the given types.
// More efficient than multiple isType calls when checking many alternatives.
// The explicit loop keeps it cheap enough to inline into large callers
// (slices.Contains is not); fixed sets on hot paths use a tokenTypeSet.
func (p *Parser) isAnyType(types ...models.TokenType) bool {
	t := p.currentToken.Token.Type
	for _, typ := range types {
		if typ == t {
			return true
		}
	}
	return false
}

// isIdentifier checks if the current token is an identifier.
// Includes both regular identifiers and double-quoted identifiers.
// In SQL, double-quoted strings are treated as identifiers (e.g., "column_name").
func (p *Parser) isIdentifier() bool {
	return p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeDoubleQuotedString)
}

// isStringLiteral checks if the current token is a string literal.
// Handles all string token subtypes (single-quoted, dollar-quoted, etc.)
func (p *Parser) isStringLiteral() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString:
		return true
	}
	return false
}

// isComparisonOperator checks if the current token is a comparison operator using O(1) switch.
func (p *Parser) isComparisonOperator() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeEq, models.TokenTypeLt, models.TokenTypeGt,
		models.TokenTypeNeq, models.TokenTypeLtEq, models.TokenTypeGtEq,
		models.TokenTypeTilde, models.TokenTypeTildeAsterisk,
		models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk:
		return true
	}
	return false
}

// isQuantifier checks if the current token is ANY or ALL using O(1) switch.
func (p *Parser) isQuantifier() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeAny, models.TokenTypeAll:
		return true
	}
	return false
}

// isBooleanLiteral checks if the current token is TRUE or FALSE using O(1) switch.
func (p *Parser) isBooleanLiteral() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeTrue, models.TokenTypeFalse:
		return true
	}
	return false
}

// =============================================================================

// expectedError returns an error for unexpected token
func (p *Parser) expectedError(expected string) error {
	return goerrors.ExpectedTokenError(expected, p.currentToken.Token.Type.String(), p.currentLocation(), "")
}

// parseIdent parses an identifier
func (p *Parser) parseIdent() *ast.Identifier {
	// Accept both regular identifiers and double-quoted identifiers
	if !p.isType(models.TokenTypeIdentifier) && !p.isType(models.TokenTypeDoubleQuotedString) {
		return nil
	}
	pos := p.currentLocation()
	q := p.currentIdentQuote()
	ident := &ast.Identifier{Name: p.currentToken.Token.Value, Pos: pos, Quoted: q == '"', QuoteStyle: q, Quotes: p.appendNamePartQuoted(0, q)}
	p.advance()
	return ident
}

// parseIdentAsString parses an identifier and returns its name as a string
func (p *Parser) parseIdentAsString() string {
	ident := p.parseIdent()
	if ident == nil {
		return ""
	}
	return ident.Name
}

// parseIdentAsStringQuoted is parseIdentAsString that also returns how the
// name was delimited (see ast.NameQuote).
func (p *Parser) parseIdentAsStringQuoted() (string, ast.NameQuote) {
	ident := p.parseIdent()
	if ident == nil {
		return "", 0
	}
	return ident.Name, ident.Quotes
}

// parseBareWordAsString parses any word-like token (identifier or keyword) and
// returns its value as a string.  This is used in contexts where arbitrary
// user-defined names may collide with SQL keywords (e.g. DCPROPERTIES keys).
// It advances the parser position and returns "" if no word-like token is found.
func (p *Parser) parseBareWordAsString() string {
	typ := p.currentToken.Token.Type
	// Reject punctuation / operator / structural tokens.
	switch typ {
	case models.TokenTypeEOF, models.TokenTypeEq, models.TokenTypeComma,
		models.TokenTypeLParen, models.TokenTypeRParen,
		models.TokenTypeLBracket, models.TokenTypeRBracket,
		models.TokenTypeLBrace, models.TokenTypeRBrace,
		models.TokenTypeSemicolon, models.TokenTypePeriod,
		models.TokenTypeUnknown:
		return ""
	}
	if p.currentToken.Token.Value == "" {
		return ""
	}
	val := p.currentToken.Token.Value
	p.advance()
	return val
}

// parseStringLiteral parses a string literal
func (p *Parser) parseStringLiteral() string {
	if !p.isStringLiteral() {
		return ""
	}
	value := p.currentToken.Token.Value
	p.advance()
	return value
}

// maxQualifiedNameParts caps the number of dot-separated parts in a qualified
// object (table, view, index, schema) name. Four parts cover the longest form
// any supported dialect accepts (SQL Server server.database.schema.table); the
// limit matches maxColumnRefParts so object and column references agree.
const maxQualifiedNameParts = maxColumnRefParts

// errQualifiedNameTooLong is the Cause of the E2004 that parseQualifiedName
// returns for a name with more than maxQualifiedNameParts parts.
var errQualifiedNameTooLong = errors.New("qualified name has too many parts")

// isQualifiedNameTooLong reports whether err is the part-limit error from
// parseQualifiedName. Callers that re-report a bad name in their own words
// ("expected table name") must pass this error through unchanged: it is raised
// after the extra '.' is consumed, so a generic message would point at a
// valid identifier.
func isQualifiedNameTooLong(err error) bool {
	return errors.Is(err, errQualifiedNameTooLong)
}

// qualifiedNameError returns err when it is the part-limit error from
// parseQualifiedName and p.expectedError(expected) otherwise.
func (p *Parser) qualifiedNameError(err error, expected string) error {
	if isQualifiedNameTooLong(err) {
		return err
	}
	return p.expectedError(expected)
}

// parseQualifiedName parses a possibly qualified object name (table,
// schema.table, db.schema.table, server.db.schema.table) and returns it as a
// dotted string. The parts are collected and joined once, so the cost is
// linear in the input, and names with more than maxQualifiedNameParts parts
// are rejected with E2004. The name keeps no delimiter record, so a BigQuery
// dashed path (my-project.d.t), which must be written back delimited, is not
// taken here; callers that need it use parseQualifiedNameQuoted.
func (p *Parser) parseQualifiedName() (string, error) {
	name, _, err := p.parseQualifiedNameOpts(false, false, false)
	return name, err
}

// Accepts IDENT or non-reserved keywords that can be used as table names
func (p *Parser) parseTableReference() (*ast.TableReference, error) {
	from, noted := p.currentPos, p.hasLostDelimiter
	name, q, err := p.parseTableNameQuoted()
	if err != nil {
		return nil, err
	}
	ref := &ast.TableReference{Name: name, NameQuote: q}
	if p.hasLostDelimiter != noted {
		ref.SetNameDots(p.recoverNameDots(from))
	}
	return ref, nil
}

// isNonReservedKeyword checks if current token is a non-reserved keyword
// that can be used as a table or column name
func (p *Parser) isNonReservedKeyword() bool {
	return p.isNonReservedWord(true)
}

// isNonReservedAliasKeyword is isNonReservedKeyword without the DDL words
// (TABLE, INDEX, PARTITION, ROWS, DEFAULT ...): those can follow a table
// reference as syntax (FROM t PARTITION (p0)), so only the plain-name words
// may serve as a table alias.
func (p *Parser) isNonReservedAliasKeyword() bool {
	return p.isNonReservedWord(false) && !p.isUnquotedWord("FINAL")
}

// isTableAliasToken reports whether the current token can name a table alias.
func (p *Parser) isTableAliasToken() bool {
	return p.isIdentifier() || p.isNonReservedAliasKeyword()
}

// isDialectUnreservedWord reports whether the current ROW, CURRENT or END
// token is not reserved in the current dialect and so may name a table or
// column. It ignores a following '(': a table name is followed by one in
// INSERT INTO end (a) and CREATE TABLE end (a INT).
func (p *Parser) isDialectUnreservedWord() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeRow:
		return p.isMariaDB()
	case models.TokenTypeCurrent, models.TokenTypeEnd:
		return p.isMySQLFamily()
	}
	return false
}

func (p *Parser) isNonReservedWord(withDDL bool) bool {
	// These keywords can be used as table/column names in most SQL dialects.
	// Use Type where possible, with value fallback for tokens that have
	// the generic TokenTypeKeyword.
	if p.duckDB() {
		return p.isDuckDBName()
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypeTarget, models.TokenTypeSource, models.TokenTypeMatched:
		return true
	case models.TokenTypeOwner, models.TokenTypeUrl, models.TokenTypeMember,
		models.TokenTypeConnector, models.TokenTypePolicy, models.TokenTypeUntil,
		models.TokenTypeValid, models.TokenTypeDcproperties, models.TokenTypeNologin,
		models.TokenTypeNocreatedb, models.TokenTypeNocreaterole, models.TokenTypeNosuperuser,
		models.TokenTypeReset:
		// Role-option words (ALTER ... OWNER TO, VALID UNTIL) are keyword
		// tokens only so those statements can match them by type.
		return true
	case models.TokenTypeAutoIncrement:
		return p.isMySQLAutoIncrementWord()
	case models.TokenTypeTable, models.TokenTypeIndex, models.TokenTypeView,
		models.TokenTypeKey, models.TokenTypeColumn, models.TokenTypeDatabase,
		models.TokenTypePartition, models.TokenTypeRows, models.TokenTypeDefault:
		// DDL keywords that are commonly used as quoted identifiers in MySQL (backtick)
		// and SQL Server (bracket) dialects, and as plain column names in ClickHouse
		// system tables (system.parts.partition, system.replicas.table,
		// system.tables.rows, etc).
		return withDDL
	case models.TokenTypeRow, models.TokenTypeCurrent, models.TokenTypeEnd:
		// Not reserved in MySQL and MariaDB (ROW only in MariaDB; MySQL 8
		// reserves it). Where an operand starts, ROW( is the row
		// constructor and END( a call, so a word before '(' is no name.
		return p.isDialectUnreservedWord() && !p.nextIsLParen()
	case models.TokenTypeKeyword:
		// Token may have generic Type; check value for specific keywords
		switch strings.ToUpper(p.currentToken.Token.Value) {
		case "TARGET", "SOURCE", "MATCHED", "VALUE", "NAME", "TYPE", "STATUS",
			"TABLES", "DATABASES":
			return true
		case "FINAL":
			// A table modifier only in ClickHouse; a plain name elsewhere
			// (dbt's WITH final AS (...) SELECT * FROM final).
			return !p.IsClickHouse()
		}
	}
	return false
}

// isMySQLAutoIncrementWord reports whether the current AUTO_INCREMENT token is
// spelled that way. No engine reserves it; SQLite reserves AUTOINCREMENT, which
// has the same token type.
func (p *Parser) isMySQLAutoIncrementWord() bool {
	return len(p.currentToken.Token.Value) == len("AUTO_INCREMENT")
}

// isOraclePseudoColumn returns true when the current keyword token is an
// Oracle/MariaDB pseudo-column that should be parsed as an expression.
func (p *Parser) isOraclePseudoColumn() bool {
	return p.isOraclePseudoColumn2(p.currentToken.Token.Value)
}

// isOraclePseudoColumn2 checks if a given name is an Oracle pseudo-column.
func (p *Parser) isOraclePseudoColumn2(name string) bool {
	switch strings.ToUpper(name) {
	case "ROWNUM", "ROWID", "LEVEL", "SYSDATE", "SYSTIMESTAMP":
		return true
	}
	return false
}

// isWindowClauseKeyword returns true if the current token is the WINDOW
// keyword that starts a named window clause (SQL:2003). Must not be consumed
// as a table alias; the quoted name "window" is one.
func (p *Parser) isWindowClauseKeyword() bool {
	return len(p.currentToken.Token.Value) >= len("WINDOW") && p.isWindowClauseKeywordAt()
}

// isWindowClauseKeywordAt is isWindowClauseKeyword past its inline screen (a matching word is at least as long as WINDOW).
func (p *Parser) isWindowClauseKeywordAt() bool {
	return p.isUnquotedWord("WINDOW")
}

// isSettingsKeyword returns true if the current token is the ClickHouse
// SETTINGS keyword. Must not be consumed as a table alias.
func (p *Parser) isSettingsKeyword() bool {
	return len(p.currentToken.Token.Value) == len("SETTINGS") && p.dialectTyped == dialect.ClickHouse && p.isUnquotedWord("SETTINGS")
}

// isReturningKeyword reports whether the current token is an unquoted
// RETURNING keyword (any case). Quoted identifiers named returning are names,
// not the keyword: quoting is the only way to use a keyword as an identifier.
func (p *Parser) isReturningKeyword() bool {
	t := p.currentToken.Token.Type
	return (t == models.TokenTypeReturning || t == models.TokenTypeIdentifier) && p.isReturningKeywordAt()
}

// isReturningKeywordAt is isReturningKeyword past its inline screen (RETURNING is a keyword or identifier token).
func (p *Parser) isReturningKeywordAt() bool {
	if p.isType(models.TokenTypeReturning) {
		return true
	}
	return p.isType(models.TokenTypeIdentifier) &&
		strings.EqualFold(p.currentToken.Token.Value, "RETURNING") &&
		!p.isQuotedIdentifierToken()
}

// isQuotedIdentifierToken reports whether the current identifier token was
// written with delimiters. Bracket identifiers record Token.Quote = '['; the
// tokenizer leaves Quote zero for backtick identifiers, so a source span wider
// than the value also counts as quoted. Tokens without spans (Start == End)
// are treated as unquoted.
func (p *Parser) isQuotedIdentifierToken() bool {
	tok := p.currentToken
	if tok.Token.Quote != 0 {
		return true
	}
	return tok.Start.Line == tok.End.Line && tok.End.Column-tok.Start.Column > len(tok.Token.Value)
}

// isDMLReturningKeyword reports whether the current token is RETURNING inside
// an INSERT source query or UPDATE ... FROM list, where it starts the
// statement's RETURNING clause rather than naming an alias (#610).
//
// A RETURNING list cannot begin with a join keyword (including ON and USING),
// a clause keyword, a comma, a dot, a closing parenthesis or the end of the
// statement, nor with any clause that may follow a table reference in the
// current dialect, so when one of those follows, the token is an ordinary
// alias (FROM s JOIN r returning ON ..., FROM s returning LEFT JOIN ...), as
// it is in dialects that do not reserve the word.
func (p *Parser) isDMLReturningKeyword() bool {
	return p.dmlReturning && p.isDMLReturningKeywordAt()
}

// isDMLReturningKeywordAt is isDMLReturningKeyword past its inline screen (only inside an INSERT source or UPDATE FROM).
func (p *Parser) isDMLReturningKeywordAt() bool {
	if p.isJSONArrayFormat() {
		return true
	}
	if !p.dmlReturning || !p.isReturningKeyword() {
		return false
	}
	next := p.peekToken().Token.Type
	if next.IsJoinKeyword() {
		return false
	}
	switch next {
	case models.TokenTypeComma, models.TokenTypePeriod, models.TokenTypeRParen,
		models.TokenTypeEOF, models.TokenTypeSemicolon,
		models.TokenTypeWhere, models.TokenTypeGroup, models.TokenTypeHaving,
		models.TokenTypeOrder, models.TokenTypeLimit, models.TokenTypeOffset,
		models.TokenTypeFetch, models.TokenTypeFor, models.TokenTypeWith,
		models.TokenTypeUnion, models.TokenTypeExcept, models.TokenTypeIntersect:
		return false
	}
	return !p.nextStartsTableClause()
}

// nextStartsTableClause reports whether the token after the current one
// starts a dialect-specific clause that may follow a table reference (WINDOW,
// QUALIFY, PIVOT, START WITH / CONNECT BY, SAMPLE, MATCH_RECOGNIZE, time
// travel, ClickHouse FINAL / PREWHERE / ARRAY JOIN / SETTINGS, MINUS). It
// evaluates the same dialect-gated predicates that guard FROM aliases, one
// token ahead, and restores the parser position before returning.
func (p *Parser) nextStartsTableClause() bool {
	savedPos, savedTok := p.currentPos, p.currentToken
	p.advance()
	defer func() { p.currentPos, p.currentToken = savedPos, savedTok }()
	if p.isWindowClauseKeyword() || p.isQualifyKeyword() || p.isMinusSetOp() ||
		p.isPivotKeyword() || p.isUnpivotKeyword() || p.isMariaDBClauseStart() ||
		p.isSampleKeyword() || p.isMatchRecognizeKeyword() ||
		p.isSnowflakeTimeTravelStart() || p.isSettingsKeyword() {
		return true
	}
	return p.dialect == string(keywords.DialectClickHouse) &&
		(p.isTokenMatch("FINAL") || p.isTokenMatch("PREWHERE") ||
			(p.isType(models.TokenTypeArray) && p.peekToken().Token.Type == models.TokenTypeJoin))
}

// canBeAlias checks if current token can be used as an alias.
// Aliases can be IDENT, double-quoted identifiers, or certain non-reserved keywords,
// but NOT contextual clause keywords that would be consumed as aliases by mistake
// (e.g. MINUS in Snowflake/Oracle, QUALIFY in Snowflake/BigQuery, WINDOW).
func (p *Parser) canBeAlias() bool {
	if p.isReservedTopName() {
		return false
	}
	// Neither isIdentifier nor isNonReservedKeyword holds at an operand end,
	// such as the "," or FROM after a select item.
	if p.atOperandEnd() {
		return false
	}
	if p.isMinusSetOp() || p.isQualifyKeyword() || p.isWindowClauseKeyword() || p.isSettingsKeyword() || p.isDMLReturningKeyword() || p.isSelectExtClauseStart() || p.isTSQLStatementStart() {
		return false
	}
	return p.isIdentifier() || p.isNonReservedKeyword()
}

// parseAlterTableStmt is a simplified version for the parser implementation
// It delegates to the more comprehensive parseAlterStatement in alter.go
func (p *Parser) parseAlterTableStmt() (ast.Statement, error) {
	// We've already consumed the ALTER token in matchType
	// This is just a placeholder that delegates to the main implementation
	return p.parseAlterStatement()
}

// joinKeywordTypes holds the token types that start a JOIN in every dialect.
var joinKeywordTypes = newTokenTypeSet(
	models.TokenTypeJoin, models.TokenTypeInner, models.TokenTypeLeft,
	models.TokenTypeRight, models.TokenTypeFull, models.TokenTypeCross,
	models.TokenTypeNatural,
)

// isJoinKeyword checks if current token is a JOIN-related keyword. It runs
// after every FROM item; without a dialect only the standard JOIN keywords
// apply, so that case is one set lookup.
func (p *Parser) isJoinKeyword() bool {
	if p.dialectTyped == dialect.Unknown {
		return joinKeywordTypes.has(p.currentToken.Token.Type)
	}
	return p.isDialectJoinKeyword()
}

// isDialectJoinKeyword is isJoinKeyword for a parser with a dialect.
func (p *Parser) isDialectJoinKeyword() bool {
	t := p.currentToken.Token.Type
	if joinKeywordTypes.has(t) {
		// ClickHouse ARRAY JOIN is handled along with the SELECT clauses.
		return p.dialectTyped != dialect.ClickHouse || !p.isClickHouseArrayJoinStart()
	}
	switch p.dialectTyped {
	case dialect.SQLServer:
		// SQL Server: OUTER APPLY starts with OUTER
		return t == models.TokenTypeOuter
	case dialect.ClickHouse:
		// ClickHouse: ANY / ALL as join strictness prefix (ANY LEFT JOIN,
		// ALL INNER JOIN), and GLOBAL JOIN — GLOBAL is TokenTypeKeyword,
		// not a dedicated join token.
		if t == models.TokenTypeAny || t == models.TokenTypeAll || p.isTokenMatch("GLOBAL") || p.isPasteJoin() {
			return true
		}
		return p.isExtJoinStart()
	case dialect.Snowflake, dialect.MySQL, dialect.MariaDB, dialect.Oracle, dialect.DuckDB:
		// ASOF, SEMI, STRAIGHT_JOIN, Oracle OUTER APPLY (see isExtJoinStart).
		return p.isExtJoinStart()
	}
	return false
}

// parseWithStatement parses a WITH statement (Common Table Expression).
// It supports both simple and recursive CTEs, multiple CTE definitions, and column specifications.
//
// Examples:
//
//	WITH sales_summary AS (SELECT region, total FROM sales) SELECT * FROM sales_summary
//	WITH RECURSIVE emp_tree AS (SELECT emp_id FROM employees) SELECT * FROM emp_tree
//	WITH first AS (SELECT * FROM t1), second AS (SELECT * FROM first) SELECT * FROM second
//	WITH summary(region, total) AS (SELECT region, SUM(amount) FROM sales GROUP BY region) SELECT * FROM summary
