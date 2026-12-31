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

package gosqlx

import (
	"context"
	"fmt"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/internal/execmask"
	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/internal/scratchparse"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Version is the current GoSQLX library version.
const Version = "1.20.0"

// Parse tokenizes and parses SQL in one call, returning an Abstract Syntax Tree (AST).
//
// This function handles all object pool management internally, making it ideal for
// simple use cases. The parser supports comprehensive SQL features including:
//
// SQL Standards (v1.6.0):
//   - DML: SELECT, INSERT, UPDATE, DELETE with complex expressions
//   - DDL: CREATE TABLE/VIEW/INDEX, ALTER TABLE, DROP statements
//   - Window Functions: ROW_NUMBER, RANK, DENSE_RANK, NTILE, LAG, LEAD, etc.
//   - CTEs: WITH clause including RECURSIVE support
//   - Set Operations: UNION, EXCEPT, INTERSECT with proper precedence
//   - JOIN Types: INNER, LEFT, RIGHT, FULL OUTER, CROSS, NATURAL
//   - MERGE: WHEN MATCHED/NOT MATCHED clauses (SQL:2003)
//   - Grouping: GROUPING SETS, ROLLUP, CUBE (SQL-99 T431)
//   - FETCH: FETCH FIRST/NEXT with ROWS ONLY, WITH TIES, PERCENT
//   - TRUNCATE: TRUNCATE TABLE with CASCADE/RESTRICT options
//   - Materialized Views: CREATE/DROP/REFRESH MATERIALIZED VIEW
//
// PostgreSQL Extensions (v1.6.0):
//   - LATERAL JOIN: Correlated subqueries in FROM clause
//   - JSON/JSONB Operators: ->, ->>, #>, #>>, @>, <@, ?, ?|, ?&, #-
//   - DISTINCT ON: PostgreSQL-specific row selection
//   - FILTER Clause: Conditional aggregation (SQL:2003 T612)
//   - RETURNING Clause: Return modified rows from INSERT/UPDATE/DELETE
//   - Aggregate ORDER BY: ORDER BY inside aggregate functions
//
// Performance: This function achieves 1.38M+ operations/second sustained throughput
// with <1μs latency through intelligent object pooling.
//
// Thread Safety: This function is thread-safe and can be called concurrently from
// multiple goroutines. Object pools are managed safely with sync.Pool.
//
// Error Handling: Returns structured errors with error codes (E1xxx for tokenization,
// E2xxx for parsing, E3xxx for semantic errors). Errors include precise line/column
// information and helpful suggestions.
//
// Example - Basic parsing:
//
//	sql := "SELECT * FROM users WHERE active = true"
//	ast, err := gosqlx.Parse(sql)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Printf("Parsed: %T\n", ast)
//
// Example - PostgreSQL JSON operators:
//
//	sql := "SELECT data->>'name' FROM users WHERE data @> '{\"status\":\"active\"}'"
//	ast, err := gosqlx.Parse(sql)
//
// Example - Window functions:
//
//	sql := `SELECT name, salary,
//	    RANK() OVER (PARTITION BY dept ORDER BY salary DESC) as rank
//	    FROM employees`
//	ast, err := gosqlx.Parse(sql)
//
// Example - LATERAL JOIN:
//
//	sql := `SELECT u.name, o.order_date FROM users u,
//	    LATERAL (SELECT * FROM orders WHERE user_id = u.id LIMIT 3) o`
//	ast, err := gosqlx.Parse(sql)
//
// For batch processing or performance-critical code, use the lower-level tokenizer
// and parser APIs directly to reuse objects across multiple queries.
//
// Retention: strings in the returned AST (identifiers, literals, names) are
// substrings of sql, so keeping any of them keeps the whole sql string alive.
// strings.Clone values you retain long-term. The results of ExtractTables,
// ExtractColumns, ExtractFunctions, ExtractMetadata and their Qualified
// variants are already independent copies. The same applies to every Parse*
// entry point in this package.
//
// See also: ParseWithContext, ParseWithTimeout, ParseMultiple for specialized use cases.
func Parse(sql string) (*ast.AST, error) {
	// Step 1: Get tokenizer from pool
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	// Step 2: Tokenize SQL into the tokenizer's scratch buffer, which is lent
	// to the parser below: it normalises the tokens in place.
	tokens, err := tokscratch.String(tkz, sql)
	if err != nil {
		return nil, newWrap(ErrTokenize, err)
	}

	// Step 3: Parse to AST directly from model tokens
	p := parser.GetParser()
	defer parser.PutParser(p)

	astNode, err := scratchparse.Parse(p, tokens)
	if err != nil {
		if !emptyinput.HasStatementTokens(tokens, tkz.Comments) {
			return ast.NewAST(), nil
		}
		return nil, newWrap(ErrSyntax, err)
	}

	return astNode, nil
}

// ParseWithContext tokenizes and parses SQL with context support for cancellation and timeouts.
//
// This function handles all object pool management internally and supports cancellation
// via the provided context. It's ideal for long-running operations, web servers, or
// any application that needs to gracefully handle timeouts and cancellation.
//
// The function checks the context before starting and periodically during parsing to
// ensure responsive cancellation. This makes it suitable for user-facing applications
// where parsing needs to be interrupted if the user cancels the operation or the
// request timeout expires.
//
// Thread Safety: This function is thread-safe and can be called concurrently from
// multiple goroutines. Each call operates on independent pooled objects.
//
// Context Handling:
//   - Returns context.Canceled if ctx.Done() is closed during parsing
//   - Returns context.DeadlineExceeded if the context timeout expires
//   - Checks context state before tokenization and parsing phases
//   - Supports context.WithTimeout, context.WithDeadline, context.WithCancel
//
// Performance: Same as Parse() - 1.38M+ ops/sec sustained with minimal context
// checking overhead (<1% performance impact).
//
// Example - Basic timeout:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
//	defer cancel()
//
//	ast, err := gosqlx.ParseWithContext(ctx, sql)
//	if err == context.DeadlineExceeded {
//	    log.Println("Parsing timed out after 5 seconds")
//	}
//
// Example - User cancellation:
//
//	ctx, cancel := context.WithCancel(context.Background())
//	defer cancel()
//
//	go func() {
//	    ast, err := gosqlx.ParseWithContext(ctx, complexSQL)
//	    if err == context.Canceled {
//	        log.Println("User cancelled parsing")
//	    }
//	}()
//
//	// User clicks cancel button
//	cancel()
//
// Example - HTTP request timeout:
//
//	func handleParse(w http.ResponseWriter, r *http.Request) {
//	    ast, err := gosqlx.ParseWithContext(r.Context(), sql)
//	    if err == context.Canceled {
//	        http.Error(w, "Request cancelled", http.StatusRequestTimeout)
//	        return
//	    }
//	}
//
// See also: ParseWithTimeout for a simpler timeout-only API.
func ParseWithContext(ctx context.Context, sql string) (*ast.AST, error) {
	// Check context before starting
	if err := ctx.Err(); err != nil {
		return nil, newWrap(ErrTimeout, err)
	}

	// Step 1: Get tokenizer from pool
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	// Step 2: Tokenize SQL with context support
	tokens, err := tokscratch.StringContext(ctx, tkz, sql)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, newWrap(ErrTimeout, ctxErr)
		}
		return nil, newWrap(ErrTokenize, err)
	}

	// Step 3: Parse to AST with context support
	p := parser.GetParser()
	defer parser.PutParser(p)

	astNode, err := scratchparse.ParseContext(ctx, p, tokens)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, newWrap(ErrTimeout, ctxErr)
		}
		if !emptyinput.HasStatementTokens(tokens, tkz.Comments) {
			return ast.NewAST(), nil
		}
		return nil, newWrap(ErrSyntax, err)
	}

	return astNode, nil
}

// ParseWithTimeout is a convenience function that parses SQL with a timeout.
//
// This is a wrapper around ParseWithContext that creates a timeout context
// automatically. It's useful for quick timeout-based parsing without manual
// context management.
//
// Example:
//
//	astNode, err := gosqlx.ParseWithTimeout(sql, 5*time.Second)
//	if err == context.DeadlineExceeded {
//	    log.Println("Parsing timed out after 5 seconds")
//	}
func ParseWithTimeout(sql string, timeout time.Duration) (*ast.AST, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	astNode, err := ParseWithContext(ctx, sql)
	if err != nil {
		// If the context timed out but ParseWithContext didn't catch it
		// (e.g., parsing completed just before the deadline on fast
		// machines), wrap with ErrTimeout so callers can rely on errors.Is.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, newWrap(ErrTimeout, ctxErr)
		}
		return nil, err
	}
	// Even on success, check whether the context deadline already expired.
	// On platforms with coarse timer resolution (e.g. Windows) a very short
	// timeout may elapse before or during the parse, but the parse still
	// completes. Callers relying on errors.Is(err, ErrTimeout) must see the
	// timeout in that case.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, newWrap(ErrTimeout, ctxErr)
	}
	return astNode, nil
}

// Validate checks if the given SQL is syntactically valid.
//
// This is a convenience function that validates syntax without returning an
// AST. It tokenizes and parses the SQL, then releases the AST.
//
// Example:
//
//	if err := gosqlx.Validate("SELECT * FROM users"); err != nil {
//	    fmt.Printf("Invalid SQL: %v\n", err)
//	}
//
// Input with no statements (empty, whitespace-only, comment-only or
// ";"-only) is valid: Validate returns nil, and Parse returns an AST with
// zero statements.
//
// Returns nil if SQL is valid, or an error describing the problem.
func Validate(sql string) error {
	err := parser.Validate(sql)
	if err != nil {
		if emptyinput.HoldsNoStatements(sql, "") {
			return nil
		}
		return newWrap(ErrSyntax, err)
	}

	return nil
}

// ParseBytes is like Parse but accepts a byte slice.
//
// This avoids the string-to-byte conversion that Parse performs internally,
// making it more efficient when you already have SQL as bytes (e.g., from
// file I/O or network reads).
//
// Example:
//
//	sqlBytes := []byte("SELECT * FROM users")
//	astNode, err := gosqlx.ParseBytes(sqlBytes)
//
// Retention: the AST does not alias sql (it may be reused after the call),
// but its strings are substrings of one internal copy of it; keeping any of
// them keeps that copy alive. See Parse.
func ParseBytes(sql []byte) (*ast.AST, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := tokscratch.Bytes(tkz, sql)
	if err != nil {
		return nil, newWrap(ErrTokenize, err)
	}

	p := parser.GetParser()
	defer parser.PutParser(p)

	astNode, err := scratchparse.Parse(p, tokens)
	if err != nil {
		if !emptyinput.HasStatementTokens(tokens, tkz.Comments) {
			return ast.NewAST(), nil
		}
		return nil, newWrap(ErrSyntax, err)
	}

	return astNode, nil
}

// MustParse is like Parse but panics on error.
//
// This is useful for parsing SQL literals at startup or in tests
// where parse errors indicate a programming bug.
//
// Example:
//
//	// In test or init()
//	ast := gosqlx.MustParse("SELECT 1")
func MustParse(sql string) *ast.AST {
	astNode, err := Parse(sql)
	if err != nil {
		panic(fmt.Errorf("gosqlx.MustParse: %w", err))
	}
	return astNode
}

// ParseMultiple parses multiple SQL statements efficiently by reusing pooled objects.
//
// This function is significantly more efficient than calling Parse() repeatedly because
// it obtains tokenizer and parser objects from the pool once and reuses them for all
// queries. This provides:
//
//   - 30-40% performance improvement for batch operations
//   - Reduced pool contention from fewer get/put operations
//   - Lower memory allocation overhead
//   - Better CPU cache locality
//
// Thread Safety: This function is thread-safe. However, if processing queries
// concurrently, use Parse() in parallel goroutines instead for better throughput.
//
// Performance: For N queries, this function has approximately O(N) performance with
// the overhead of object pool operations amortized across all queries. Benchmarks show:
//   - 10 queries: ~40% faster than 10x Parse() calls
//   - 100 queries: ~45% faster than 100x Parse() calls
//   - 1000 queries: ~50% faster than 1000x Parse() calls
//
// Error Handling: Returns an error for the first query that fails to parse. The error
// includes the query index (0-based) to identify which query failed. No ASTs are
// returned on error: the already-parsed ASTs are released back to the pool.
//
// Memory Management: The tokenizer and parser are returned to their pools via defer,
// even if an error occurs during parsing. On success the caller owns every returned
// *ast.AST and may return each one to the pool with ast.ReleaseAST when done.
//
// Example - Batch parsing:
//
//	queries := []string{
//	    "SELECT * FROM users",
//	    "SELECT * FROM orders",
//	    "INSERT INTO logs (message) VALUES ('test')",
//	}
//	asts, err := gosqlx.ParseMultiple(queries)
//	if err != nil {
//	    log.Fatalf("Batch parsing failed: %v", err)
//	}
//	fmt.Printf("Parsed %d queries\n", len(asts))
//
// Example - Processing migration scripts:
//
//	migrationSQL := []string{
//	    "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100))",
//	    "CREATE INDEX idx_users_name ON users(name)",
//	    "INSERT INTO users VALUES (1, 'admin')",
//	}
//	asts, err := gosqlx.ParseMultiple(migrationSQL)
//
// Example - Analyzing query logs:
//
//	queryLog := loadQueryLog() // []string of SQL queries
//	asts, err := gosqlx.ParseMultiple(queryLog)
//	for i, ast := range asts {
//	    tables := gosqlx.ExtractTables(ast)
//	    fmt.Printf("Query %d uses tables: %v\n", i, tables)
//	}
//
// For concurrent processing of independent queries, use Parse() in parallel:
//
//	var wg sync.WaitGroup
//	for _, sql := range queries {
//	    wg.Add(1)
//	    go func(s string) {
//	        defer wg.Done()
//	        ast, _ := gosqlx.Parse(s)
//	        // Process ast
//	    }(sql)
//	}
//	wg.Wait()
//
// See also: ValidateMultiple for validation-only batch processing.
func ParseMultiple(queries []string) ([]*ast.AST, error) {
	// Get resources from pools once
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	p := parser.GetParser()
	defer parser.PutParser(p)

	results := make([]*ast.AST, 0, len(queries))

	for i, sql := range queries {
		// Reset tokenizer and parser state between queries to ensure full isolation.
		// Without parser reset, residual state (depth, dialect, strict) could leak
		// between queries in the batch.
		tkz.Reset()
		p.Reset()

		// Tokenize
		tokens, err := tokscratch.String(tkz, sql)
		if err != nil {
			releaseASTs(results)
			return nil, fmt.Errorf("query %d: %w: %w", i, ErrTokenize, err)
		}

		// Parse directly from model tokens
		astNode, err := scratchparse.Parse(p, tokens)
		if err != nil {
			releaseASTs(results)
			return nil, fmt.Errorf("query %d: %w: %w", i, ErrSyntax, err)
		}

		results = append(results, astNode)
	}

	return results, nil
}

// ValidateMultiple validates multiple SQL statements.
//
// Returns nil if all statements are valid, or an error for the first
// invalid statement encountered.
//
// Example:
//
//	queries := []string{
//	    "SELECT * FROM users",
//	    "INVALID SQL HERE",
//	}
//	if err := gosqlx.ValidateMultiple(queries); err != nil {
//	    fmt.Printf("Validation failed: %v\n", err)
//	}
func ValidateMultiple(queries []string) error {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	p := parser.GetParser()
	defer parser.PutParser(p)

	for i, sql := range queries {
		tkz.Reset()
		p.Reset()

		// Tokenize
		tokens, err := tokscratch.String(tkz, sql)
		if err != nil {
			return fmt.Errorf("query %d: %w: %w", i, ErrTokenize, err)
		}

		// Parse directly from model tokens. The AST is only needed for
		// validation, so it is returned to the pool immediately.
		tree, err := scratchparse.Parse(p, tokens)
		if err != nil {
			return fmt.Errorf("query %d: %w: %w", i, ErrSyntax, err)
		}
		ast.ReleaseAST(tree)
	}

	return nil
}

// releaseASTs returns every AST in results to the pool. It is used to clean up
// the partial results of a batch operation that failed part-way through.
func releaseASTs(results []*ast.AST) {
	for _, r := range results {
		ast.ReleaseAST(r)
	}
}

// FormatOptions controls SQL formatting behavior for the Format function.
//
// This type provides configuration for SQL code formatting, including indentation,
// keyword casing, and line length limits. The formatting engine aims to produce
// readable, consistent SQL code following industry best practices.
//
// Default values are optimized for readability and compatibility with most SQL
// style guides. Use DefaultFormatOptions() to get a pre-configured instance with
// sensible defaults.
//
// Thread Safety: FormatOptions instances are safe to use concurrently as long as
// they are not modified after creation. The recommended pattern is to create
// FormatOptions once and reuse them for all formatting operations.
//
// Example - Custom formatting options:
//
//	opts := gosqlx.FormatOptions{
//	    IndentSize:        4,              // 4 spaces per indent level
//	    UppercaseKeywords: true,           // SQL keywords in UPPERCASE
//	    AddSemicolon:      true,           // Ensure trailing semicolon
//	    SingleLineLimit:   100,            // Break lines at 100 characters
//	}
//	formatted, err := gosqlx.Format(sql, opts)
//
// Example - PostgreSQL style:
//
//	opts := gosqlx.DefaultFormatOptions()
//	opts.IndentSize = 2
//	opts.UppercaseKeywords = false  // PostgreSQL convention: lowercase
//
// Example - Enterprise style (UPPERCASE):
//
//	opts := gosqlx.DefaultFormatOptions()
//	opts.UppercaseKeywords = true
//	opts.AddSemicolon = true
type FormatOptions struct {
	// IndentSize is the number of spaces to use for each indentation level.
	// Common values are 2 (compact) or 4 (readable).
	//
	// Default: 2 spaces
	// Recommended range: 2-4 spaces
	//
	// Example with IndentSize=2:
	//   SELECT
	//     column1,
	//     column2
	//   FROM table
	IndentSize int

	// UppercaseKeywords determines whether SQL keywords should be converted to uppercase.
	// When true, keywords like SELECT, FROM, WHERE become uppercase.
	// When false, keywords remain in their original case or lowercase.
	//
	// Default: false (preserve original case)
	//
	// Note: PostgreSQL convention typically uses lowercase keywords, while
	// Oracle and SQL Server often use uppercase. Choose based on your dialect.
	UppercaseKeywords bool

	// AddSemicolon ends the last statement with a semicolon if it has none.
	// A statement the source followed by another without ";" (T-SQL
	// scripts, GO batches) is left without one: a ";" there can change how
	// the engine reads the script (ROLLBACK TRANSACTION followed by THROW
	// names a transaction THROW).
	//
	// Default: false (preserve original)
	//
	// When true:  "SELECT * FROM users"  -> "SELECT * FROM users;"
	// When false: "SELECT * FROM users"  -> "SELECT * FROM users"
	AddSemicolon bool

	// SingleLineLimit is the maximum line length in characters.
	//
	// Deprecated: This field currently has no effect on formatting output.
	// Line-breaking support is planned for a future release. The value is
	// still accepted to avoid breaking existing callers that set it.
	SingleLineLimit int

	// Parameters reads the parameters that applications write (?, :name, %s,
	// %(name)s) in every dialect and keeps them as they are. See
	// WithParameters.
	//
	// Default: false
	Parameters bool

	// Jinja preserves Jinja and dbt constructs while formatting SQL.
	Jinja bool
}

// hostSyntax is the notation read besides the dialect.
func (o FormatOptions) hostSyntax() models.HostSyntax {
	var h models.HostSyntax
	if o.Parameters {
		h |= models.HostParameters
	}
	return h
}

// DefaultFormatOptions returns a FormatOptions value with sensible defaults.
//
// The defaults are:
//   - IndentSize: 2 spaces per indent level
//   - UppercaseKeywords: false (preserve original case)
//   - AddSemicolon: false (preserve original termination)
//   - SingleLineLimit: 80 characters
//
// Use the returned value as a starting point and override individual fields
// to match your project's SQL style guide:
//
//	opts := gosqlx.DefaultFormatOptions()
//	opts.UppercaseKeywords = true  // enforce UPPERCASE keywords
//	opts.AddSemicolon = true       // always terminate with ;
//	formatted, err := gosqlx.Format(sql, opts)
func DefaultFormatOptions() FormatOptions {
	return FormatOptions{
		IndentSize:        2,
		UppercaseKeywords: false,
		AddSemicolon:      false,
		SingleLineLimit:   80,
	}
}

// Format parses SQL into an AST and renders it back to text using the
// AST-based formatting engine. The result is syntactically valid, consistently
// styled SQL controlled by the provided FormatOptions.
//
// Example:
//
//	sql := "select * from users where active=true"
//	opts := gosqlx.DefaultFormatOptions()
//	opts.UppercaseKeywords = true
//	formatted, err := gosqlx.Format(sql, opts)
//
// Comments are preserved: a comment between statements stays between them, a
// trailing comment stays after its statement, and a comment inside a statement
// stays next to the token it was written against. An optimizer hint
// (/*+ ... */) directly after the first keyword of a statement is kept there.
// With the MySQL and MariaDB dialects (FormatWithDialect), a statement that
// holds an executable comment (/*!50001 ... */, /*M! ... */) is written
// exactly as in the source; the other statements are formatted. SQL whose comments cannot be kept faithfully, such as a hint
// inside a subquery, is rejected with an error wrapping
// formatter.ErrUnplaceableComment instead of being rewritten without them.
//
// Procedure, trigger and block bodies kept as written keep their source line
// layout, and typed SQL Server BEGIN ... END and TRY/CATCH blocks are laid out
// one statement per line, unless options ask for compact output. With the
// SQL Server dialect a MERGE keeps its ';' even as the last statement or
// before GO, also as the end of an IF, WHILE or procedure body kept as
// written, since SQL Server requires it (error 10713).
//
// Input with no statements formats to "" when blank and is returned
// verbatim when it holds only comments or ";". That includes a MySQL/MariaDB
// executable comment with only ";" around it (/*! SET x=1 */;), which is
// kept exactly as written.
//
// Returns the formatted SQL string or an error if SQL is invalid.
func Format(sql string, options FormatOptions) (string, error) {
	return formatSQL(sql, options, "")
}

// FormatWithDialect is Format for SQL in a specific dialect: the SQL is
// tokenized and parsed with the dialect's rules, and dialect-specific
// constructs are rendered for that dialect (for example TOP versus LIMIT).
// Comments and optimizer hints are preserved exactly as in Format.
//
// An empty dialect behaves like Format. An unknown dialect returns an error
// wrapping ErrUnsupportedDialect.
func FormatWithDialect(sql string, options FormatOptions, dialect keywords.SQLDialect) (string, error) {
	d, err := keywords.ResolveDialect(string(dialect))
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedDialect, dialect)
	}
	return formatSQL(sql, options, d)
}

func formatSQL(sql string, options FormatOptions, dialect keywords.SQLDialect) (string, error) {
	if options.Jinja {
		return jinja.Format(sql, func(masked string) (string, error) { return formatSQLMasked(masked, options, dialect, true) })
	}
	return formatSQLMasked(sql, options, dialect, true)
}

// formatMasked formats a MySQL/MariaDB script whose statements parse only
// with their executable comments run: those statements are written as in the
// source, as every statement with an executable comment is (see execmask).
func formatMasked(sql string, options FormatOptions, dialect keywords.SQLDialect, masked bool) (string, bool) {
	if !masked {
		return "", false
	}
	m, ok := execmask.Mask(sql, dialect, options.hostSyntax())
	if !ok {
		return "", false
	}
	out, err := formatSQLMasked(m.SQL, options, dialect, false)
	if err != nil {
		return "", false
	}
	return m.Restore(out)
}

// formatSQLMasked is formatSQL; masked allows the retry of a MySQL/MariaDB
// script whose statements parse only with their executable comments run
// (see execmask).
func formatSQLMasked(sql string, options FormatOptions, dialect keywords.SQLDialect, masked bool) (string, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	// Executable comments (/*! .. */) stay comments: this code reproduces or
	// classifies the source text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(dialect)
	}
	host := options.hostSyntax()
	tkz.SetHostSyntax(host)

	tokens, err := tokscratch.String(tkz, sql)
	if err != nil {
		return "", fmt.Errorf("cannot format invalid SQL: %w: %w", ErrTokenize, err)
	}
	comments := tkz.Comments

	var parsedAST *ast.AST
	if dialect == keywords.DialectOracle {
		// Only the source-aware parser can distinguish an execute line from
		// a slash whose line also contains a SQL comment. Executable comments
		// are MySQL/MariaDB only, so tokens are what ParseWithDialect would
		// produce: parse them with the source rather than tokenize again.
		parsedAST, err = parsehook.ParseTokensWithSource(tokens, sql, dialect)
	} else {
		p := parser.GetParser()
		defer parser.PutParser(p)
		if dialect != "" {
			p.ApplyOptions(parser.WithDialect(string(dialect)))
		}
		parsedAST, err = p.ParseFromModelTokens(tokens)
	}
	if err != nil {
		if emptyinput.OnlyTerminators(tokens) {
			// Nothing to format: blank input formats to "", comments are
			// returned verbatim, executable comments (/*! SET x=1 */;)
			// included.
			return emptyinput.FormatResult(sql), nil
		}
		if out, ok := formatMasked(sql, options, dialect, masked); ok {
			return out, nil
		}
		return "", fmt.Errorf("cannot format invalid SQL: %w: %w", ErrSyntax, err)
	}
	defer ast.ReleaseAST(parsedAST)

	// Convert gosqlx FormatOptions to ast.FormatOptions
	kwCase := ast.KeywordPreserve
	if options.UppercaseKeywords {
		kwCase = ast.KeywordUpper
	}
	astOpts := ast.FormatOptions{
		IndentStyle:      ast.IndentSpaces,
		IndentWidth:      options.IndentSize,
		KeywordCase:      kwCase,
		LineWidth:        options.SingleLineLimit,
		NewlinePerClause: options.IndentSize > 0,
		AddSemicolon:     options.AddSemicolon,
		Dialect:          string(dialect),
		// The SQL was parsed in this dialect: format it as written.
		SourceDialect: string(dialect),
		HostSyntax:    host,
	}

	if len(comments) == 0 {
		// The source lets readable output keep the line layout of bodies
		// the parser keeps as written (procedures, PL/SQL blocks).
		out, err := formatter.FormatASTSource(parsedAST, astOpts, sql, tokens)
		if err != nil {
			return "", fmt.Errorf("cannot format SQL: %w", err)
		}
		return formatter.RestoreSourceCaseWithSyntax(out, tokens, string(dialect), host), nil
	}

	// Comments go back around the statements they belonged to. A comment that
	// cannot be put back faithfully (an optimizer hint that is not directly
	// after its statement's first keyword) is an error rather than silently
	// dropped or moved: either would change what the statement does.
	if err := formatter.CheckNameDelimiters(parsedAST); err != nil {
		return "", fmt.Errorf("cannot format SQL: %w", err)
	}
	stmts := make([]string, len(parsedAST.Statements))
	for i, stmt := range parsedAST.Statements {
		localOpts := astOpts
		if (i < len(parsedAST.ExecuteSlash) && parsedAST.ExecuteSlash[i]) || parsedAST.IsUnterminated(i) {
			localOpts.AddSemicolon = false
		}
		stmts[i], err = formatter.FormatStatementChecked(stmt, localOpts)
		if err != nil {
			return "", fmt.Errorf("cannot format SQL: %w", err)
		}
		stmts[i] = formatter.RestoreUnicodeIdentifiers(parsedAST, i, stmts[i], localOpts.Dialect)
		stmts[i] = formatter.EnsureStatementTerminator(stmt, stmts[i], localOpts.AddSemicolon)
	}
	layout := formatter.CommentLayout{Terminator: ";", Gap: "\n", Dialect: string(dialect), HostSyntax: host, Batches: formatter.BatchPositions(parsedAST), Starts: formatter.StatementPositions(parsedAST),
		VerbatimLines: astOpts.NewlinePerClause, Source: sql}
	if options.AddSemicolon {
		layout.Terminator = "" // non-batch statements already end with ';'
	}
	out, err := formatter.JoinASTWithComments(parsedAST, stmts, tokens, comments, layout)
	if err != nil {
		return "", fmt.Errorf("cannot format SQL: %w", err)
	}
	return formatter.RestoreSourceCaseWithSyntax(out, tokens, string(dialect), host), nil
}

// ParseWithRecovery tokenizes and parses SQL with error recovery, returning
// partial AST statements and all collected errors. Unlike Parse, it does not
// stop at the first error - it synchronises and continues, collecting every
// error it can find. This is ideal for IDE / LSP use-cases where the user
// wants to see all diagnostics at once.
//
// Thread Safety: safe for concurrent use; each call uses pooled objects.
func ParseWithRecovery(sql string) ([]ast.Statement, []error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := tokscratch.String(tkz, sql)
	if err != nil {
		return nil, []error{newWrap(ErrTokenize, err)}
	}

	p := parser.GetParser()
	defer parser.PutParser(p)

	stmts, recoveryErrs := p.ParseWithRecoveryFromModelTokens(tokens)
	if len(recoveryErrs) > 0 {
		wrapped := make([]error, len(recoveryErrs))
		for i, e := range recoveryErrs {
			wrapped[i] = newWrap(ErrSyntax, e)
		}
		return stmts, wrapped
	}
	return stmts, nil
}

// ParseWithDialect tokenizes and parses SQL using a specific SQL dialect for
// keyword recognition and dialect-aware parsing rules.
//
// This is a top-level convenience wrapper around pkg/sql/parser.ParseWithDialect.
// It is equivalent to calling Parse but instructs the tokenizer and parser to
// apply dialect-specific rules (e.g., MySQL-specific syntax, PostgreSQL extensions).
//
// Supported dialects:
//   - keywords.DialectGeneric    - generic SQL (default fallback)
//   - keywords.DialectMySQL      - MySQL / MariaDB
//   - keywords.DialectPostgreSQL - PostgreSQL
//   - keywords.DialectSQLite     - SQLite
//   - keywords.DialectSQLServer  - Microsoft SQL Server (T-SQL)
//   - keywords.DialectOracle     - Oracle Database (PL/SQL)
//   - keywords.DialectSnowflake  - Snowflake SQL
//
// Example - parse MySQL-specific syntax:
//
//	sql := "INSERT INTO t (id, name) VALUES (1, 'Alice') ON DUPLICATE KEY UPDATE name=VALUES(name)"
//	ast, err := gosqlx.ParseWithDialect(sql, keywords.DialectMySQL)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Example - parse PostgreSQL JSON operators:
//
//	sql := "SELECT data->>'name' FROM users"
//	ast, err := gosqlx.ParseWithDialect(sql, keywords.DialectPostgreSQL)
//
// Returns an error if the dialect is unknown or if SQL is syntactically invalid.
// Errors are wrapped with gosqlx sentinel errors (ErrUnsupportedDialect, ErrSyntax,
// ErrTokenize) so callers can match via errors.Is.
func ParseWithDialect(sql string, dialect keywords.SQLDialect) (*ast.AST, error) {
	d, rerr := keywords.ResolveDialect(string(dialect))
	if rerr != nil {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedDialect, dialect)
	}
	astNode, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		if emptyinput.HoldsNoStatements(sql, d) {
			return ast.NewAST(), nil
		}
		return nil, newWrap(ErrSyntax, err)
	}
	return astNode, nil
}

// Normalize returns the version-2 token-stream normal form of sql. It redacts
// data literals to "?", canonicalizes keywords and aliases, and collapses
// repeated normalized IN-list elements and VALUES rows. Type modifiers,
// string aliases and predicate constants such as IS TRUE are preserved.
// Keyword name parts adjacent to a dot retain their case, including ASC.
// Existing parameter placeholders ($1, ?, :name) are preserved unless
// WithFingerprintFolding is passed.
//
// Pass WithDialect to tokenize with a dialect's quoting and escape rules
// (MySQL backticks and double-quoted strings, SQL Server brackets, Snowflake
// backslash escapes), and WithFingerprintFolding to fold bind parameters and
// signed numbers. Other options are ignored.
//
// Normalize reports tokenization errors and empty input, but does not validate
// SQL syntax. Call Validate first when syntax validation is required. For the
// v1.17 parse-and-format output or dialect selection, import
// pkg/fingerprint and use fingerprint.NormalizeWithOptions.
//
// Example:
//
//	norm, err := gosqlx.Normalize("SELECT * FROM users WHERE id = 42")
//	// norm == "SELECT * FROM users WHERE id = ?"
func Normalize(sql string, opts ...Option) (string, error) {
	fo := fingerprintOptions(opts)
	if fo == (fingerprint.Options{}) {
		return fingerprint.Normalize(sql)
	}
	return fingerprint.NormalizeWithOptions(sql, fo)
}

// fingerprintOptions extracts the dialect that WithDialect selected and the
// mode that WithFingerprintFolding selected. Other options do not affect
// normalization.
func fingerprintOptions(opts []Option) fingerprint.Options {
	var o parseOptions
	for _, apply := range opts {
		if apply != nil {
			apply(&o)
		}
	}
	fo := fingerprint.Options{Dialect: keywords.SQLDialect(o.dialect)}
	if o.fold {
		fo.Mode = fingerprint.ModeFolded
	}
	return fo
}

// Fingerprint returns "v2:" followed by the 64-character lowercase SHA-256 hex
// digest of the version-2 normal form (67 bytes total). Queries that differ
// only in redacted data literals produce the same fingerprint, making this
// suitable for query deduplication, caching, and slow-query grouping.
//
// Fingerprint does not validate SQL syntax; call Validate first if needed.
// To reproduce unprefixed v1.17 fingerprints, use
// fingerprint.FingerprintWithOptions with fingerprint.Options{Mode:
// fingerprint.ModeLegacy}. Use fingerprint.VersionOf to distinguish versions;
// recompute stored fingerprints or key on both versions during migration.
//
// Example:
//
//	fp1, _ := gosqlx.Fingerprint("SELECT * FROM users WHERE id = 1")
//	fp2, _ := gosqlx.Fingerprint("SELECT * FROM users WHERE id = 999")
//	// fp1 == fp2
//
// Pass WithDialect to select the dialect, as for Normalize. With
// WithFingerprintFolding the result is a "v3:" fingerprint of the folded
// normal form (fingerprint.ModeFolded).
func Fingerprint(sql string, opts ...Option) (string, error) {
	fo := fingerprintOptions(opts)
	if fo == (fingerprint.Options{}) {
		return fingerprint.Fingerprint(sql)
	}
	return fingerprint.FingerprintWithOptions(sql, fo)
}

// Transpile converts SQL from one dialect to another.
//
// Supported dialect pairs:
//   - MySQL → PostgreSQL  (AUTO_INCREMENT→SERIAL, TINYINT(1)→BOOLEAN)
//   - PostgreSQL → MySQL  (SERIAL→AUTO_INCREMENT, ILIKE→LOWER() LIKE LOWER())
//   - PostgreSQL → SQLite (SERIAL→INTEGER, array types→TEXT)
//
// Other pairs get the common rewrites (row limits, operators, quoting, string
// literals, and the semantic translations described in package transpiler).
// Coverage is best-effort. A construct listed in the package transpiler
// tables that the target cannot represent returns a
// *transpiler.UnsupportedConstructError (several are returned together in a
// *transpiler.UnsupportedConstructsError), and the rendered SQL must parse with
// the target dialect's parser. Comments are kept. A function that no table lists is not checked
// for its meaning, so it can pass through unchanged. SQL that both dialects
// accept but evaluate differently is rewritten where the tree proves its
// meaning (NULL ordering, date arithmetic, integer division, MySQL CAST
// types, ClickHouse LAG/LEAD and ROLLUP defaults as a target) and copied
// unchanged otherwise (a DATE column plus a number, division of columns,
// collation); see
// https://github.com/ajitpratap0/GoSQLX/blob/main/docs/CLI_GUIDE.md#semantic-rewrites
//
// Input with no statements (empty, whitespace-only, comment-only or only
// ";") returns "" and no error, as Format and Validate treat it.
//
// Example:
//
//	result, err := gosqlx.Transpile(
//	    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
//	    keywords.DialectMySQL,
//	    keywords.DialectPostgreSQL,
//	)
//	// result: "CREATE TABLE t (id SERIAL PRIMARY KEY)"
func Transpile(sql string, from, to keywords.SQLDialect) (string, error) {
	return transpiler.Transpile(sql, from, to)
}
