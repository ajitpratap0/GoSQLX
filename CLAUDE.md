# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

GoSQLX is a **production-ready**, **race-free**, high-performance SQL parsing SDK for Go that provides lexing, parsing, and AST generation with zero-copy optimizations. The library is designed for enterprise use with comprehensive object pooling for memory efficiency.

**Requirements**: Go 1.27+ (the module tracks the latest Go release and uses Go 1.27 APIs)

**Production Status**: ✅ Validated for production deployment (v1.6.0+, current: v1.21.0)
- Thread-safe with zero race conditions (20,000+ concurrent operations tested)
- 1.38M+ ops/sec sustained, 1.5M peak with memory-efficient object pooling
- ~80-85% SQL-99 compliance (window functions, CTEs, set operations, MERGE, etc.)
- Multi-dialect support: PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, ClickHouse, DuckDB (9 dialects with dedicated grammar); `--dialect` also accepts `generic`, `bigquery`, `redshift` (12 names)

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
errors     → models, internal/credmask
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
security   → internal/credmask, sql/ast (scanner; tests also pull parser, tokenizer)
linter     → internal/credmask, sql/parser, sql/tokenizer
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
task engines            # Run translated SQL on real databases (needs Docker)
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

This is the only release checklist. Main is protected, and version tags are
created only from main after the release PR merges. **(M)** marks a
maintainer-only step. `X.Y.Z` is the new version.

Feature PRs add a `changelog.d/<slug>.<section>.md` fragment. Workflow and
GoReleaser fixes must merge before the tag: a tag run, and any re-run of it,
uses the files at the tag.

### 1. Release PR (branch `docs/vX.Y.Z-release`)

1. **(M)** Merge what belongs in the release and hold other merges until the tag
   is pushed. At a minor release, consider dispatching `pgo-refresh.yml` first.
2. Bump the version in:
   - `pkg/gosqlx/gosqlx.go` (`const Version`)
   - `server.json`, `glama.json`
   - `npm/package.json`
   - `vscode-extension/package.json` and `package-lock.json`
     (`npm version X.Y.Z --no-git-tag-version`), plus an entry in
     `vscode-extension/CHANGELOG.md`
   - `plugins/gosqlx/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`
   - `performance_baselines.json` (the `version` field only)
   - `python/pyproject.toml`, `__version__` in `python/pygosqlx/__init__.py`,
     and the changes section of `python/README.md`
   - version notes in `cmd/gosqlx/doc.go`, `cmd/gosqlx/cmd/doc.go`, `cmd/gosqlx/cmd/root.go` and this
     file's "Production Status"; the Supported Versions table in `SECURITY.md`

   Do **not** bump `doc.go`, `pkg/gosqlx/doc.go`, `docs/*.md` banners or
   `website/src/data/metrics.ts` yet: `gen-readme-metrics --check` compares them
   with the latest tag.
3. Run `task changelog:collect`. In `CHANGELOG.md`, add the `## [X.Y.Z] - date`
   heading and summary, and update the compare links at the bottom: add
   `[X.Y.Z]: .../compare/vPREV...vX.Y.Z` and point `[Unreleased]` at
   `vX.Y.Z...HEAD`.
4. Add a `vPREV → vX.Y.Z` section to `docs/MIGRATION.md` covering every entry
   under Breaking Changes and Behavior Changes.
5. Run `go test ./pkg/gosqlx -run 'Manifest|Version'` and the full gate.
6. **(M)** Merge the PR.

### 2. Before tagging

1. Wait until every workflow on the merge commit is green. A queued or cancelled
   run is not green.
2. The merge redeploys the hosted MCP server (`deploy-mcp.yml`). Wait until
   `curl -fsS https://mcp.gosqlx.dev/health` reports `X.Y.Z`; `publish-mcp.yml`
   waits only five minutes for it. **(M)** Fix Render if it does not.

### 3. Tag **(M)**

```bash
git fetch origin
git tag -a vX.Y.Z <merge commit SHA> -m "vX.Y.Z: <summary>"
git push origin vX.Y.Z
```

Do **not** run `gh release create`: GoReleaser creates the GitHub release.
A pre-release tag (`vX.Y.Z-rc.1`, with `Version` set to match) skips the VS Code,
PyPI and MCP Registry publishes and does not move the image's `latest`.

### 4. Watch and verify

The tag starts `release.yml`, `vscode-publish.yml`, `pygosqlx-release.yml` and
`bench-compare.yml`. `release.yml` then dispatches `glama-sync.yml`,
`container.yml` and `publish-mcp.yml`. Watch all seven. **(M)** Approve any
environment that asks.

- GitHub release: twelve archives (six `gosqlx_X.Y.Z_*` with the CLI, six
  `gosqlx_tools_*`) and `checksums.txt`. The Action's Marketplace
  listing shows `vX.Y.Z` (**(M)** if not, edit the release and publish it to the
  Marketplace).
- `GOPROXY=https://proxy.golang.org go list -m github.com/ajitpratap0/GoSQLX@vX.Y.Z`
- VS Code Marketplace: `X.Y.Z` on all five platforms.
- PyPI `pygosqlx` `X.Y.Z`: five wheels and the sdist. If a macOS job never gets
  a runner, use "Re-run failed jobs".
- `docker buildx imagetools inspect ghcr.io/ajitpratap0/gosqlx-mcp:X.Y.Z`, and
  the same digest on `latest`.
- Homebrew formula: `scripts/release/homebrew-formula.sh vX.Y.Z` prints it with
  the hashes of the release; put it in the tap as `Formula/gosqlx.rb`.
- MCP Registry lists `X.Y.Z` as latest.
- **(M)** Glama: follow the job summary of `glama-sync.yml`; publishing the Glama
  release is manual.

### 5. Move `v1` **(M)**

Only after step 4, for a stable `v1.x` release. `@v1` is what users of the GitHub
Action run.

```bash
git tag -fa v1 'vX.Y.Z^{commit}' -m "v1: vX.Y.Z"
git push -f origin v1
```

The push starts `bench-compare.yml` again; it does not start a release.

### 6. Post-tag PR (branch `docs/vX.Y.Z-post-tag`, same day)

Open it right after the tag: until it merges, the README metrics check fails on
PRs.

1. Pins:
   - version history in `doc.go`; version banner in `pkg/gosqlx/doc.go`
   - `task docs:metrics` (README block, `docs/*.md` banners, website
     `PROJECT.version`)
   - the version line in `llms.txt`, `examples/README.md`, install pins in
     `docs/guides/` and the website articles
   - the Action commit SHA in `ACTION_README.md`
   - `integrations/gorm` and `integrations/opentelemetry`: require `vX.Y.Z`
     (`go get github.com/ajitpratap0/GoSQLX@vX.Y.Z && go mod tidy`)
2. Benchmarks. Wait for the tag's `bench-compare.yml` run (about two hours), then
   on a quiet machine:

   ```bash
   gh run list --workflow bench-compare.yml --branch vX.Y.Z
   task release:refresh-benchmarks TAG=vX.Y.Z
   ```

   It records the parse medians in `metrics.json`, `metrics.ts` and
   `performance_baselines.json`, and copies the comparison results. Review the
   diff, update the `llms.txt` performance line, and run `task docs:metrics`
   again. Push these to the same PR: `claims-drift.yml` fails on it until then.
3. **(M)** Merge. Update the GitHub About text if it quotes a stale figure, then
   run `gh workflow run claims-drift.yml` and check it passes.

### If something fails

Never move or delete a `vX.Y.Z` tag once pushed: the Go module proxy, PyPI and
the VS Code Marketplace keep what they got. **(M)** for everything below.

- **Tests fail in `release.yml`** (nothing released by it): re-run a flaky job.
  For a real fault, release `vX.Y.(Z+1)` and `retract` `vX.Y.Z` in `go.mod`. The
  VS Code and PyPI publishes do not wait for these tests; check them.
- **GoReleaser fails part-way:** "Re-run failed jobs". Delete a leftover draft
  release for the tag, not the tag.
- **A step after GoReleaser fails:** do not re-run the job (it would rebuild and
  replace the published assets). Run the missing workflow from main:
  `gh workflow run glama-sync.yml -f tag=vX.Y.Z`,
  `gh workflow run container.yml -f tag=vX.Y.Z -f latest=true`,
  `gh workflow run publish-mcp.yml -f tag=vX.Y.Z`.
- **VS Code publish fails:** "Re-run failed jobs", or
  `gh workflow run vscode-publish.yml -f tag=vX.Y.Z`. Published platforms are
  skipped.
- **PyPI publish fails:** "Re-run failed jobs" in the same run. Do not rebuild:
  PyPI accepts an identical file again but rejects a changed one.
- **Bad release:** ship a patch release with `retract`; yank the files on PyPI.
  Point `v1` back at the previous release. Move the image's `latest` back with
  `container.yml -f tag=vPREV -f latest=true`, and roll the hosted MCP server
  back in Render.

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
