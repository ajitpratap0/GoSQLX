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
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Option configures parse behavior for ParseTree, ParseReader, and future
// parsing entry points that follow the functional-options pattern.
//
// Options are applied in the order they are passed. Later options override
// earlier ones when they touch the same field. Passing zero options selects
// sensible defaults (generic dialect, no timeout, non-strict parsing).
//
// Options are the recommended configuration surface for new code. The older
// ParseWithContext / ParseWithDialect / ParseWithTimeout / ParseWithRecovery
// entry points remain fully supported for backward compatibility but are
// combinatorial; Option avoids that combinatorial explosion.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(
//	    ctx, sql,
//	    gosqlx.WithDialect("postgresql"),
//	    gosqlx.WithTimeout(3*time.Second),
//	)
type Option func(*parseOptions)

// parseOptions is the internal, mutable bag that Option functions write into.
// It is intentionally unexported: callers compose behavior through With* helpers.
type parseOptions struct {
	// dialect selects SQL dialect keyword recognition and grammar rules.
	// Empty string means generic SQL (library default).
	dialect string

	// strict enables strict parsing (e.g., reject empty statements between
	// semicolons). When false, the parser is lenient for backward compat.
	strict bool

	// pipesAsConcat mirrors the MySQL/MariaDB PIPES_AS_CONCAT SQL mode:
	// || is concatenation instead of logical OR. No effect in other dialects.
	pipesAsConcat bool

	// timeout applies a parse-time deadline to contexts passed without one.
	// Zero means no deadline applied by the options layer.
	timeout time.Duration

	// recover enables error-recovery parsing — returns partial results and all
	// collected diagnostics rather than stopping at the first error.
	recover bool

	// maxBytes caps the number of bytes ParseReader / ParseReaderMultiple will
	// read from an io.Reader. Zero means unbounded (backward-compatible default).
	// Inputs that exceed the cap are rejected with ErrTooLarge before any
	// parsing work begins.
	maxBytes int64

	// comments attaches the comments the tokenizer captured to the parsed
	// AST (ast.AST.Comments), so FormatTree and FormatAST write them back.
	comments bool

	// host is the notation read besides the dialect (WithParameters).
	host models.HostSyntax

	// jinja reads templates (WithJinja); template is the one being parsed.
	jinja    bool
	template *jinja.Template

	// fold selects fingerprint.ModeFolded in Normalize and Fingerprint.
	fold bool
}

// defaultParseOptions returns the baseline configuration used when no options
// are supplied. It is safe to mutate the returned value.
func defaultParseOptions() parseOptions {
	return parseOptions{
		dialect: "",
		strict:  false,
		timeout: 0,
		recover: false,
	}
}

// applyOptions folds the provided options over the default configuration.
func applyOptions(opts []Option) parseOptions {
	o := defaultParseOptions()
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		opt(&o)
	}
	return o
}

// WithDialect selects the SQL dialect for keyword recognition and
// dialect-specific grammar rules.
//
// Supported values include (see pkg/sql/keywords for the canonical list):
//   - "generic"    — generic SQL (default when empty)
//   - "mysql"      — MySQL
//   - "mariadb"    — MariaDB
//   - "postgresql" — PostgreSQL
//   - "sqlite"     — SQLite
//   - "sqlserver"  — Microsoft SQL Server (T-SQL)
//   - "oracle"     — Oracle (PL/SQL)
//   - "snowflake"  — Snowflake
//   - "clickhouse" — ClickHouse
//   - "duckdb"     — DuckDB
//
// Unknown dialect strings are passed through to the parser, which returns an
// ErrUnsupportedDialect-wrapped error if it cannot resolve the name.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(ctx, sql, gosqlx.WithDialect("mysql"))
func WithDialect(dialect string) Option {
	return func(o *parseOptions) {
		o.dialect = dialect
	}
}

// WithStrict enables strict parsing mode. In strict mode the parser rejects
// constructs it would otherwise silently tolerate (for example, lone
// semicolons producing empty statements).
//
// Default is lenient (non-strict) for backward compatibility.
func WithStrict() Option {
	return func(o *parseOptions) {
		o.strict = true
	}
}

// WithPipesAsConcat mirrors the MySQL / MariaDB PIPES_AS_CONCAT SQL mode, so
// || is parsed as string concatenation instead of logical OR.
//
// With WithDialect("mysql") or WithDialect("mariadb") the parser follows the
// server default and treats || as logical OR with OR precedence: the result
// is the same AST as the OR keyword. Every other dialect already treats || as
// concatenation, so this option only matters for MySQL and MariaDB.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(ctx, "SELECT first || ' ' || last FROM t",
//	    gosqlx.WithDialect("mysql"), gosqlx.WithPipesAsConcat())
func WithPipesAsConcat() Option {
	return func(o *parseOptions) {
		o.pipesAsConcat = true
	}
}

// WithTimeout applies a parse-time deadline. If the caller already passes a
// context with an earlier deadline, the caller's deadline wins; this option
// only tightens contexts that have no deadline of their own.
//
// A non-positive duration disables the timeout.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(ctx, sql, gosqlx.WithTimeout(2*time.Second))
func WithTimeout(d time.Duration) Option {
	return func(o *parseOptions) {
		o.timeout = d
	}
}

// WithMaxBytes caps the number of bytes ParseReader and ParseReaderMultiple
// will read from an io.Reader. A zero or negative value disables the cap and
// preserves the original unbounded behaviour (the default).
//
// When the cap is exceeded the reader entry points abort before any parsing
// work is attempted and return an error that satisfies
// errors.Is(err, ErrTooLarge). The reader is drained only up to maxBytes+1
// bytes, so hostile 100 MB inputs will not cause a ~2x allocation spike.
//
// Example — reject inputs larger than 1 MiB:
//
//	tree, err := gosqlx.ParseReader(ctx, r, gosqlx.WithMaxBytes(1<<20))
//	if errors.Is(err, gosqlx.ErrTooLarge) {
//	    // surface a 413-style error to the caller
//	}
func WithMaxBytes(n int64) Option {
	return func(o *parseOptions) {
		o.maxBytes = n
	}
}

// WithRecovery enables error-recovery parsing. When set, the parser
// synchronizes after errors and continues, returning partial statements and
// the full list of diagnostics rather than failing at the first error.
//
// Consumers that need diagnostics (IDEs, LSP servers, linters) should prefer
// this mode. When WithRecovery is set, ParseTree returns a *Tree whose
// Statements may include nil entries for unparseable segments; inspect the
// returned error via errors.Is(err, ErrSyntax) / ErrTokenize to identify the
// kinds of problems collected.
func WithRecovery() Option {
	return func(o *parseOptions) {
		o.recover = true
	}
}

// WithComments keeps the comments of the SQL text: the tokenizer's comments
// are attached to the parsed ast.AST (AST.Comments), and FormatTree and
// FormatAST write them back out. Without it comments are discarded, which is
// the default because they cost an allocation and most callers only inspect
// the tree.
//
// FormatTree and FormatAST place comments without knowing where in the text
// they stood: comments on their own line go in front of the query, comments
// that shared a line with SQL after it. To keep each comment next to its
// statement, and to keep optimizer hints in place, format the text with
// Format instead.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(ctx, "SELECT 1 -- one", gosqlx.WithComments())
//	out := gosqlx.FormatTree(tree) // "SELECT 1 -- one"
func WithComments() Option {
	return func(o *parseOptions) {
		o.comments = true
	}
}

// WithJinja reads Jinja and dbt templates without executing them.
func WithJinja() Option {
	return func(o *parseOptions) { o.jinja = true }
}

// WithParameters reads the parameters that applications write in their SQL, in
// every dialect and next to the dialect's own: ? and ?1, :name and :1, %s
// (also %b and %t), and %(name)s. Each becomes an ast.LiteralValue of type
// "placeholder" that holds the source text, so formatting writes it back
// unchanged. In this mode %% is
// the modulo operator, as the drivers that use %s require.
//
// It is off by default because the text with its parameters is not SQL that a
// database accepts. A character that already has a meaning where it stands
// keeps it: a % b, data ? 'key', a[1:n] and x::int read as before.
//
// Example:
//
//	tree, err := gosqlx.ParseTree(ctx, "SELECT * FROM users WHERE id = %(id)s",
//	    gosqlx.WithDialect("postgresql"), gosqlx.WithParameters())
func WithParameters() Option {
	return func(o *parseOptions) {
		o.host |= models.HostParameters
	}
}

// WithFingerprintFolding makes Normalize and Fingerprint fold bind
// parameters and signed numbers (fingerprint.ModeFolded): every parameter
// style ($1, ?, :name, @p, %s, %(name)s, ...) becomes ?, and a sign written
// directly before a numeric literal is dropped, so x = -1 groups with x = 1.
// Fingerprints then carry the "v3:" prefix instead of "v2:". Other entry
// points ignore this option. The default does not fold and keeps the "v2:"
// values it computed before the option existed, apart from the round-trip
// fixes listed in the changelog.
//
// Example:
//
//	fp, err := gosqlx.Fingerprint("SELECT * FROM users WHERE id = $1",
//	    gosqlx.WithFingerprintFolding())
//	// fp equals the fingerprint of "SELECT * FROM users WHERE id = ?"
func WithFingerprintFolding() Option {
	return func(o *parseOptions) {
		o.fold = true
	}
}
