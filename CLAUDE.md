# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

GoSQLX is a **production-ready**, **race-free**, high-performance SQL parsing SDK for Go that provides lexing, parsing, and AST generation with zero-copy optimizations. The library is designed for enterprise use with comprehensive object pooling for memory efficiency.

**Requirements**: Go 1.27+ (the module tracks the latest Go release and uses Go 1.27 APIs)

**Production Status**: ✅ Validated for production deployment (v1.6.0+, current: v1.20.0)
- Thread-safe with zero race conditions (20,000+ concurrent operations tested)
- 1.38M+ ops/sec sustained, 1.5M peak with memory-efficient object pooling
- ~80-85% SQL-99 compliance (window functions, CTEs, set operations, MERGE, etc.)
- Multi-dialect support: PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, ClickHouse (8 dialects with dedicated grammar); `--dialect` also accepts `generic`, `bigquery`, `redshift` (11 names)

## Engineering Principles (maintainer rules)

- **Fix the root cause, the right way.** Prefer the correct fix over a
  workaround, even when it is a larger refactor or changes public API or
  behaviour. Never relax a test, threshold or timeout to hide a problem.
- **Breaking changes are allowed when they are the right fix.** Ship them in
  the current release (no separate major version or `/v2` module path) with
  an explicit migration entry in a `changelog.d/<slug>.breaking-changes.md`
  fragment and the PR body. Do not substitute an opt-in flag or compatibility shim for the right
  design unless the maintainer asks for one.
- **Nothing is deferred to a future major ("2.0", "v-next").** Work planned for
  a later major ships in the current release. An idea with weak evidence is
  prototyped and measured now, then shipped or closed with the numbers.
- **Measure, don't assume.** Performance changes are judged by the amd64 perf
  gate (`.github/workflows/perf-gate.yml`); missing a target is reported, not
  hidden.

## Agent Routing (AI-assisted work in this repo)

- **Send bounded implementation to Codex** via `~/.claude/scripts/codex-implement`
  (fast service tier) when owned files, acceptance cases and verification commands
  can be stated up front and the change is big enough to repay the brief; make
  small edits directly. Use `--model gpt-6.3-astra` for hard or cross-cutting
  changes, `gpt-6.2-sol` (the wrapper default) for standard tasks, and
  `gpt-6-luna` for mechanical edits, docs and bulk fixes.
- **When the work has to be done in Claude**, use Sonnet 5.5 for implementation and
  review and Haiku 5.5 for extraction, docs and simple checks.
- **Opus 5.5 plans and orchestrates.** It writes each change's plan and the
  Codex brief, coordinates the work through dynamic workflows and makes
  decisions. **Opus reviews every plan before Codex implements it and every
  PR before it merges**, with no exceptions for earlier approvals.
- **Cleanup is part of every task.** When a task finishes (merged, closed or
  skipped), remove its worktree and its local and remote branches, its Codex
  run directories and per-run `GOCACHE` dirs, any probe or throwaway branches,
  scratch builds, and leftover background processes. Never delete
  `~/Library/Caches/go-build` or another task's files. An open PR keeps its
  worktree as the handoff, with build junk removed.
- Codex never commits or pushes. The orchestrator reviews the diff and runs the
  full gate (`task check`, `task test:cbinding`, `go test ./pkg/compatibility/...`,
  staticcheck) before any commit.

## Architecture

### Core Components

- **Tokenizer** (`pkg/sql/tokenizer/`): Zero-copy SQL lexer with full UTF-8 support
- **Parser** (`pkg/sql/parser/`): Recursive descent parser with one-token lookahead
- **AST** (`pkg/sql/ast/`): Abstract Syntax Tree nodes with visitor pattern support
- **Keywords** (`pkg/sql/keywords/`): Multi-dialect SQL keyword definitions
- **Models** (`pkg/models/`): Core data structures (tokens, spans, locations)
- **Errors** (`pkg/errors/`): Structured error handling with position tracking
- **Metrics** (`pkg/metrics/`): Production performance monitoring
- **Security** (`pkg/sql/security/`): SQL injection detection with severity classification
- **Linter** (`pkg/linter/`): SQL linting engine with 30 built-in rules (L001-L030)
- **Highlight** (`pkg/highlight/`): Dialect-aware SQL syntax highlighting (spans, ANSI/HTML/CSS renderers, themes)
- **LSP** (`pkg/lsp/`): Language Server Protocol for IDE integration
- **GoSQLX** (`pkg/gosqlx/`): High-level simple API (recommended for most users)
- **Compatibility** (`pkg/compatibility/`): API stability testing

### Token Processing Pipeline

```
Raw SQL bytes → tokenizer.Tokenize() → []models.TokenWithSpan
             → parser.ParseFromModelTokens() → *ast.AST
```

### Object Pooling (Critical for Performance)

The codebase uses extensive sync.Pool for all major data structures:
- `ast.NewAST()` / `ast.ReleaseAST()` - AST container
- `tokenizer.GetTokenizer()` / `tokenizer.PutTokenizer()` - Tokenizer instances
- Individual pools for SELECT, INSERT, UPDATE, DELETE statements
- Expression pools for identifiers, binary expressions, literals

### Module Dependencies

Clean hierarchy with minimal coupling (verified against production imports):
```
# Core parsing chain
models     → (no deps)
errors     → models
metrics    → (no deps)
keywords   → (no deps)
token      → (no deps)
tokenizer  → models, errors, metrics, keywords
ast        → models, metrics, internal/reflplan
parser     → models, errors, keywords, token, tokenizer, ast

# Higher-level / product packages
formatter  → models, sql/ast, sql/parser, sql/tokenizer
transform  → formatter, sql/ast, sql/keywords, sql/parser, sql/tokenizer
fingerprint→ formatter, sql/ast, sql/parser, sql/tokenizer
security   → sql/ast            (scanner; tests also pull parser, tokenizer)
linter     → sql/parser, sql/tokenizer
           # rule sub-packages additionally import: linter, models, sql/ast
highlight  → models, errors, sql/keywords, sql/tokenizer
lsp        → errors, models, gosqlx, sql/keywords, sql/parser, sql/tokenizer
cbinding   → gosqlx, errors, formatter, linter (+ rule sub-packages), sql/ast,
             sql/keywords, sql/parser, sql/security
             (requires CGO; excluded from task test:race)

# High-level wrapper
gosqlx     → all of the above (top-level convenience API)
```

Notes:
- `pkg/cbinding` requires `CGO_ENABLED=1`. The Taskfile splits this out: `task test:race`
  runs everything except cbinding, and `task test:cbinding` runs cbinding with CGO on.
  CI workflows must follow the same split or cbinding is silently skipped.
- `keywords` has no intra-module deps — it's a pure keyword table.
- `ast` depends on `models` (spans, locations) and `metrics` (pool instrumentation),
  NOT on `token` in production code.

## Development Commands

This project uses [Task](https://taskfile.dev) as the task runner:
```bash
brew install go-task                                  # macOS
go install github.com/go-task/task/v3/cmd/task@v3.55.0   # elsewhere (pinned)
```

### Essential Commands
```bash
task                    # Show all available tasks
task build              # Build all packages
task build:cli          # Build CLI binary
task install            # Install CLI globally
task test               # Run all tests
task test:race          # Run tests with race detection (required)
task test:pkg PKG=./pkg/sql/parser  # Test specific package
task bench              # Run benchmarks with memory tracking
task coverage           # Generate coverage report
task quality            # Run fmt, vet, lint
task check              # Full suite: format, vet, lint, test:race
task ci                 # Full CI pipeline
```

### Running a Single Test
```bash
go test -v -run TestSpecificName ./pkg/sql/parser/
go test -v -run "TestParser_Window.*" ./pkg/sql/parser/
go test -v -run "TestParser_TupleIn/Basic" ./pkg/sql/parser/  # Run specific subtest
```

### CLI Tool
```bash
./gosqlx validate "SELECT * FROM users"
./gosqlx format -i query.sql
./gosqlx analyze "SELECT COUNT(*) FROM orders GROUP BY status"
./gosqlx parse -f json query.sql
./gosqlx lsp                    # Start LSP server
./gosqlx lint query.sql         # Run linter
```

## Key Implementation Patterns

### Memory Management (MANDATORY)
Always use `defer` with pool return functions:

```go
// High-level API (recommended for most use cases)
ast, err := gosqlx.Parse("SELECT * FROM users")
// No cleanup needed - handled automatically

// Low-level API (for fine-grained control)
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)  // MANDATORY

astObj := ast.NewAST()
defer ast.ReleaseAST(astObj)       // MANDATORY
```

### Parser Architecture
- Recursive descent with one-token lookahead
- Main file: `pkg/sql/parser/parser.go`
- Window functions: `parseFunctionCall()`, `parseWindowSpec()`, `parseWindowFrame()`
- CTEs: WITH clause with RECURSIVE support
- Set operations: UNION/EXCEPT/INTERSECT with left-associative parsing
- JOINs: All types with proper left-associative tree logic

### Error Handling
- Always check errors from tokenizer and parser
- Errors include position information (`models.Location`)
- Error codes: E1001-E3004 for tokenizer, parser, semantic errors
- Use `pkg/errors/` for structured error creation

### Safe Type Assertions in Tests
Always use the two-value form for type assertions to avoid panics:
```go
stmt, ok := tree.Statements[0].(*ast.SelectStatement)
if !ok {
    t.Fatalf("expected SelectStatement, got %T", tree.Statements[0])
}
```

## Testing Requirements

### Race Detection is Mandatory
```bash
task test:race                           # Primary method
go test -race -timeout 60s ./...         # Direct command
```

### Coverage by Package
- `pkg/models/`: 100% - All core data structures
- `pkg/sql/ast/`: 73.4% - AST nodes
- `pkg/sql/tokenizer/`: 76.1% - Zero-copy operations
- `pkg/sql/parser/`: 76.1% - All SQL features
- `pkg/errors/`: 95.6% - Error handling

### Benchmarking
```bash
task bench                                                    # All benchmarks
go test -bench=BenchmarkName -benchmem ./pkg/sql/parser/     # Specific benchmark
go test -bench=. -benchmem -cpuprofile=cpu.prof ./pkg/...    # With profiling
```

### Performance Regression Tests
- `TestPerformanceRegression` is a smoke test only (loose ceilings in `performance_baselines.json`); the real gate is `task bench:gate` plus `task bench:baseline` (`benchmarks/baselines/<arch>.json`), see `docs/PERFORMANCE_METHODOLOGY.md`
- Run locally: `go test -run TestPerformanceRegression ./pkg/sql/parser/`
- Skip with race detector (adds 3-5x overhead): automatically skipped

## Common Workflows

### Adding a New SQL Feature
1. Update tokens in `pkg/models/token.go` (if needed)
2. Add keywords to `pkg/sql/keywords/` (if needed)
3. Extend AST nodes in `pkg/sql/ast/`
4. Add parsing logic in `pkg/sql/parser/parser.go`
5. Write comprehensive tests
6. Run: `task test:race && task bench`
7. If you change public API, run `task docs:examples` (compiles the Go examples in `README.md` and `docs/`; put `<!-- old API -->` above a snippet that shows a removed API on purpose)
8. Add a `changelog.d/<slug>.<section>.md` fragment with Markdown list items (see `changelog.d/README.md`), then run `task changelog:check`.

### Debugging Parsing Issues
```bash
go test -v -run TestTokenizer_YourTest ./pkg/sql/tokenizer/
go test -v -run TestParser_YourTest ./pkg/sql/parser/
```

Use the visitor pattern in `pkg/sql/ast/visitor.go` to traverse and inspect AST.

## Release Workflow

Main is protected, and tags are created only from main after the release PR merges.

```bash
# 1. Develop in feature branch
git checkout -b feature/branch-name
# ... make changes, add a changelog.d/<slug>.<section>.md fragment ...
git push origin feature/branch-name

# 2. Create PR and get it merged

# 3. After merge, create docs PR for release finalization
git checkout main && git pull
git checkout -b docs/vX.Y.Z-release
task changelog:collect
# Update CHANGELOG.md with version and date
git push origin docs/vX.Y.Z-release

# 4. After docs PR merged, create tag
git checkout main && git pull
git tag vX.Y.Z -a -m "vX.Y.Z: Release notes"
git push origin vX.Y.Z

# 5. Create GitHub release
gh release create vX.Y.Z --title "vX.Y.Z: Title" --notes "..."

# 6. Post-tag refresh (same day)
gh run list --workflow bench-compare.yml --branch vX.Y.Z
git checkout -b docs/vX.Y.Z-post-tag
# Run on a quiet machine; refresh benchmark results and print parse medians.
task release:refresh-benchmarks TAG=vX.Y.Z
# Hand-copy printed medians into performance_baselines.json and website/src/data/metrics.ts.
# Update the llms.txt performance line, then sync README banners and pins.
task docs:metrics
git push origin docs/vX.Y.Z-post-tag
gh pr create --fill
# After the PR merges, run:
gh workflow run claims-drift.yml
```

Why: the tag push runs bench-compare automatically, but publishing its results is a PR; claims-drift fails weekly until that PR lands.

## Pre-commit Hooks

The repository has pre-commit hooks that run:
1. `go fmt` - Code formatting
2. `go vet` - Static analysis
3. `go test -short` - Short test suite

Install with: `task hooks:install`

## Additional Documentation

- `docs/GETTING_STARTED.md` - Quick start guide
- `docs/USAGE_GUIDE.md` - Comprehensive usage patterns
- `docs/LSP_GUIDE.md` - LSP server and IDE integration
- `docs/LINTING_RULES.md` - All 30 linting rules reference
- `docs/SQL_COMPATIBILITY.md` - SQL dialect compatibility matrix
- `docs/ARCHITECTURE.md` - Detailed system design
- `https://gosqlx.dev` - Official website with interactive playground
- `https://gosqlx.dev/playground/` - WASM-powered SQL playground
