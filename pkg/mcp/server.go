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

package mcp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/mark3labs/mcp-go/util"

	"github.com/ajitpratap0/GoSQLX/internal/mcphttp"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Server wraps the MCP server with all GoSQLX tools and UI resources registered.
type Server struct {
	cfg    *Config
	mcpSrv *mcpserver.MCPServer

	// The streamable HTTP transport is built once, on first use by Handler or
	// Start, because building it starts a session-sweeper goroutine that only
	// Shutdown stops.
	streamMu  sync.Mutex
	streamSrv *mcpserver.StreamableHTTPServer

	// sessionIdleTTL and transportLogger default to SessionIdleTTL and
	// newTransportLogger; tests override them before the first Handler call.
	sessionIdleTTL  time.Duration
	transportLogger util.Logger
}

// serverInstructions is returned in the initialize result so the client
// model knows when to reach for each tool. The dialect sentence is built from
// keywords.DialectNames and DialectAliases, so it cannot drift from the enum.
var serverInstructions = `GoSQLX parses, validates, formats, lints, and security-scans SQL locally. ` +
	`All tools are read-only, deterministic, and never connect to a database or execute SQL.

Pick the narrowest tool for the request:
- analyze_sql: one-shot review of a query (validity, statement types, tables/columns/functions, security findings, lint verdict and violations, formatted SQL). Prefer it when the user asks to "review", "check", or "analyze" SQL; hosts that support MCP Apps render it as an interactive report.
- validate_sql: is the SQL syntactically valid; unchecked_statements lists statements accepted as text without a full syntax check, mostly procedural code.
- format_sql: pretty-print SQL, one clause per line. Options: uppercase_keywords=true upper-cases all keywords, but not data type names (default false: clause keywords upper-case, other keywords such as like may keep their input case); indent_size=0 puts each statement on one line, larger values only indent nested blocks such as CREATE TABLE columns; add_semicolon appends ";".
- parse_sql: statement count and AST statement types.
- extract_metadata: tables, columns, and functions referenced.
- security_scan: SQL-injection pattern detection (tautologies, UNION-based, stacked queries, comment bypass, ...), with severities.
- lint_sql: the default core profile checks style (L001-L010). Set profile to "full" for all 30 rules including safety, performance and naming. analyze_sql always uses core. The passed field follows the gosqlx lint verdict, and parse_error reports syntax errors.

Every tool except security_scan takes an optional dialect: ` + strings.Join(sqlkeywords.DialectNames(), ", ") +
	`. Names are case-insensitive, and aliases are accepted (` + strings.Join(sqlkeywords.DialectAliases(), ", ") +
	`). Pass the dialect when the target database is known; SQL Server T-SQL (TOP, BEGIN TRY ... END CATCH) needs sqlserver. Without it the generic parser is used.

Pass the SQL text exactly as the user wrote it. Results are JSON; summarise them for the user rather than repeating them verbatim.`

// New creates a Server with all GoSQLX tools and the analysis widget resource registered.
func New(cfg *Config) *Server {
	s := &Server{
		cfg:             cfg,
		sessionIdleTTL:  SessionIdleTTL,
		transportLogger: newTransportLogger(),
	}
	s.mcpSrv = mcpserver.NewMCPServer(
		"gosqlx-mcp",
		gosqlx.Version,
		mcpserver.WithToolCapabilities(false),
		mcpserver.WithResourceCapabilities(false, false),
		mcpserver.WithInstructions(serverInstructions),
	)
	s.registerTools()
	s.registerResources()
	return s
}

// ToolCount reports how many tools are registered.
func (s *Server) ToolCount() int {
	return len(s.mcpSrv.ListTools())
}

// Handler returns the HTTP handler chain (MCP server + auth middleware)
// without starting an HTTP server. Use this when you need to wrap
// the handler with additional middleware (e.g., rate limiting).
//
// The returned handler does NOT apply RateLimitMiddleware or
// NewRateLimitMiddleware, so it has no per-client rate limit, GET stream
// cap, body read deadline or 64KB body cap. Wrap it with
// NewRateLimitMiddleware (as cmd/gosqlx-mcp does) before exposing it to
// untrusted clients.
//
// Every call shares one streamable HTTP transport, whose idle-session sweeper
// runs in a background goroutine until Shutdown is called.
func (s *Server) Handler() http.Handler {
	return BearerAuthMiddleware(s.cfg, s.streamable())
}

// SessionIdleTTL is how long an idle MCP session's transport state is kept.
// Clients that disconnect without sending DELETE (the common case for hosted
// assistants) would otherwise leave their session state in memory until the
// process restarts. The sweep runs every SessionIdleTTL/2, so state is removed
// 30 to 45 minutes after a session's last request.
//
// The transport is stateless (see newSessionIdManager): session IDs are
// random, not recorded, and any well-formed ID is accepted, so sweeping (or
// DELETE) frees memory but does not invalidate an ID. The privacy policy on
// gosqlx.dev cites this value.
const SessionIdleTTL = 30 * time.Minute

// streamable returns the server's streamable HTTP transport, building it with
// idle session sweeping on first use.
func (s *Server) streamable() *mcpserver.StreamableHTTPServer {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.streamSrv == nil {
		s.streamSrv = mcpserver.NewStreamableHTTPServer(s.mcpSrv,
			mcpserver.WithSessionIdManager(newSessionIdManager()),
			mcpserver.WithSessionIdleTTL(s.sessionIdleTTL),
			mcpserver.WithLogger(s.transportLogger),
		)
	}
	return s.streamSrv
}

// newSessionIdManager returns the session ID manager for the HTTP transport.
//
// It is pinned explicitly rather than left to mcp-go's default so that an
// upstream default change cannot silently switch the public, unauthenticated
// server to mcp-go's InsecureStatefulSessionIdManager. That manager records
// every terminated session ID in a sync.Map that is never pruned
// (server/streamable_http.go in mcp-go v0.45.0, the terminated field and its
// Store in Terminate), so memory would grow with every session a client opens
// and closes, and the IDs would be retained for the life of the process.
//
// StatelessGeneratingSessionIdManager issues random IDs, checks only their
// format, and keeps no record of issued or terminated IDs. None of the GoSQLX
// tools needs per-session state, so nothing depends on a terminated ID being
// rejected; the transport's own per-session state is still freed by DELETE
// and by the idle sweeper (see SessionIdleTTL).
func newSessionIdManager() mcpserver.SessionIdManager {
	return &mcpserver.StatelessGeneratingSessionIdManager{}
}

// Shutdown stops the background session sweeper of the HTTP transport. It
// does not close an http.Server the caller built around Handler; shut that
// down separately. Handlers returned earlier keep serving requests, without
// idle-session sweeping. Shutdown is safe to call more than once and when
// Handler or Start was never called.
func (s *Server) Shutdown(ctx context.Context) error {
	s.streamMu.Lock()
	streamSrv := s.streamSrv
	s.streamMu.Unlock()
	if streamSrv == nil {
		return nil // never built, so no sweeper is running
	}
	if err := streamSrv.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown MCP transport: %w", err)
	}
	return nil
}

// transportLogger adapts mcp-go's transport logging so that session IDs are
// never logged, as the privacy policy on gosqlx.dev promises.
//
// Informational messages are dropped because they carry session IDs (e.g.
// "Sweeping expired session: <id>"). Error messages are logged, but their
// arguments are printed only for formats known to carry no session ID (I/O
// failures and fixed sentinel errors); for any other format the arguments are
// replaced with a placeholder. This matters because some mcp-go errors embed
// the client-supplied Mcp-Session-Id header, e.g. "Failed to deliver sampling
// response: no active session found for session <id>", which any client can
// trigger by POSTing a response-shaped JSON-RPC message.
type transportLogger struct {
	logger *log.Logger
}

// transportErrorsWithSafeArgs lists the mcp-go v0.45.0 Errorf formats whose
// arguments never include a session ID. Formats not listed here (including
// ones added by future mcp-go releases) are logged with redacted arguments.
var transportErrorsWithSafeArgs = map[string]bool{
	"Failed to write SSE event: %v":                true,
	"Failed to write SSE event during drain: %v":   true,
	"Failed to write final SSE response event: %v": true,
	"Failed to write response: %v":                 true,
	"Failed to register POST session: %v":          true, // ErrSessionExists only
	"Failed to write JSONRPCError: %v":             true,
}

// redactedArg replaces each argument of a transport error whose format is not
// in transportErrorsWithSafeArgs.
const redactedArg = "[redacted]"

// sessionIDPattern matches the IDs mcp-go generates. It is applied to every
// logged error as a second line of defence.
var sessionIDPattern = regexp.MustCompile(`mcp-session-[0-9A-Fa-f-]+`)

func newTransportLogger() util.Logger {
	return transportLogger{logger: log.Default()}
}

func (transportLogger) Infof(string, ...any) {}

func (l transportLogger) Errorf(format string, v ...any) {
	args := v
	if !transportErrorsWithSafeArgs[format] {
		args = make([]any, len(v))
		for i := range args {
			args[i] = redactedArg
		}
	}
	msg := sessionIDPattern.ReplaceAllString(fmt.Sprintf(format, args...), "mcp-session-"+redactedArg)
	l.logger.Printf("gosqlx-mcp: transport error: %s", msg)
}

// Cfg returns the server configuration.
func (s *Server) Cfg() *Config {
	return s.cfg
}

// MCPServer returns the underlying MCPServer for use with alternative transports
// such as stdio (mcpserver.NewStdioServer).
func (s *Server) MCPServer() *mcpserver.MCPServer {
	return s.mcpSrv
}

// Start binds to cfg.Addr() and serves using streamable HTTP transport.
// It blocks until ctx is cancelled or a fatal error occurs; either way the
// HTTP server and the transport's session sweeper are shut down.
//
// Start applies bearer auth only. It does NOT apply RateLimitMiddleware or
// NewRateLimitMiddleware, so there is no rate limit, GET stream cap, body
// read deadline or request body size cap. When the server is exposed to
// untrusted clients, build your own http.Server around Handler wrapped with
// NewRateLimitMiddleware (as cmd/gosqlx-mcp does) instead of calling Start.
func (s *Server) Start(ctx context.Context) error {
	httpSrv := &http.Server{
		Addr:              s.cfg.Addr(),
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// See mcphttp.MaxHeaderValueCount; over-limit requests get 431.
		MaxHeaderValueCount: mcphttp.MaxHeaderValueCount,
	}

	stopped := make(chan struct{})  // ListenAndServe has returned
	shutDown := make(chan struct{}) // both servers are shut down
	// #nosec G118 -- shutdown must outlive the cancelled ctx, so it deliberately uses a fresh context
	go func() {
		defer close(shutDown)
		select {
		case <-ctx.Done():
		case <-stopped: // ListenAndServe failed; do not wait for ctx
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = s.Shutdown(shutdownCtx)
	}()

	log.Printf("gosqlx-mcp: listening on %s (auth=%v)\n", s.cfg.Addr(), s.cfg.AuthEnabled())
	err := httpSrv.ListenAndServe()
	close(stopped)
	<-shutDown
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}

// readOnlyAnnotations are shared by every GoSQLX tool: pure local computation
// on the SQL text, no side effects, no network or database access. ChatGPT
// requires readOnly/destructive/openWorld to be set explicitly.
func readOnlyAnnotations(title string) []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithTitleAnnotation(title),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
	}
}

// newTool assembles a tool from shared annotations, _meta and its own options.
func newTool(name, title, description string, meta *mcp.Meta, opts ...mcp.ToolOption) mcp.Tool {
	all := make([]mcp.ToolOption, 0, len(opts)+7)
	all = append(all, mcp.WithDescription(description))
	all = append(all, readOnlyAnnotations(title)...)
	all = append(all, withToolMeta(meta))
	all = append(all, opts...)
	return mcp.NewTool(name, all...)
}

// supportedDialects lists the dialect values accepted by validate_sql and parse_sql.
// It is derived from keywords.DialectNames, the single source of truth, and each
// one is accepted by gosqlx.ParseWithDialect.
var supportedDialects = sqlkeywords.DialectNames()

// dialectEnum is the JSON-schema enum of every dialect argument: the canonical
// names plus the aliases the resolver accepts, so a client that enforces the
// advertised enum can still send mssql, tsql or pg.
var dialectEnum = func() []string {
	aliases := sqlkeywords.DialectAliases()
	sort.Strings(aliases)
	return append(append([]string{}, supportedDialects...), aliases...)
}()

// dialectDescription is the description of every dialect argument. The enum
// lists the lower-case spellings; the server also accepts any casing of them.
func dialectDescription(extra string) string {
	d := "SQL dialect: " + strings.Join(supportedDialects, ", ") +
		". Names are case-insensitive and aliases are accepted (" +
		strings.Join(sqlkeywords.DialectAliases(), ", ") + "); the enum lists the lower-case spellings."
	if extra != "" {
		d += " " + extra
	}
	return d
}

// registerTools adds all 7 GoSQLX tools with their JSON Schema definitions.
func (s *Server) registerTools() {
	cfg := s.cfg

	s.mcpSrv.AddTool(
		newTool("validate_sql", "Validate SQL",
			"Use this when the user wants to know whether a SQL statement is syntactically valid, "+
				"optionally for a specific dialect. Returns {valid: bool, error?: string, dialect?: string, "+
				"statement_count?: number, unchecked_statements?: {count, statements}}; unchecked_statements lists "+
				"statements kept as verbatim text whose syntax was not fully checked: procedural code, and statements in a form GoSQLX does not know.",
			toolMeta(cfg, "Validating SQL…", "Validated SQL", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to validate"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing")),
				mcp.Enum(dialectEnum...),
			),
		),
		handleValidateSQL,
	)

	s.mcpSrv.AddTool(
		newTool("format_sql", "Format SQL",
			"Use this when the user wants SQL pretty-printed or reformatted: one clause per line, "+
				"optional upper-case keywords and trailing semicolon. Comments are preserved; "+
				"unplaceable optimizer hints are refused. "+
				"Returns {formatted_sql, options}.",
			toolMeta(cfg, "Formatting SQL…", "Formatted SQL", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to format"),
			),
			mcp.WithNumber("indent_size",
				mcp.Description("Spaces per indent level (integer 0-16) for nested blocks such as CREATE TABLE columns; "+
					"clauses always start at column 0. 0 puts each statement on one line (default: 2)"),
			),
			mcp.WithBoolean("uppercase_keywords",
				mcp.Description("true upper-cases all SQL keywords (AND, IN, CASE, ...), but not data type names. "+
					"false keeps the formatter's casing: clause keywords (SELECT, FROM, WHERE, ...) "+
					"upper-case, other keywords (e.g. like) may keep their input case (default: false)"),
			),
			mcp.WithBoolean("add_semicolon",
				mcp.Description("Append a trailing semicolon (default: false)"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing (use sqlserver to format T-SQL blocks)")),
				mcp.Enum(dialectEnum...),
			),
		),
		handleFormatSQL,
	)

	s.mcpSrv.AddTool(
		newTool("parse_sql", "Parse SQL",
			"Use this when the user wants to know how SQL parses: returns an AST summary with "+
				"the statement count and the type of each statement, optionally for a specific dialect. "+
				"GO batch separators are excluded from the count.",
			toolMeta(cfg, "Parsing SQL…", "Parsed SQL", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to parse"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing")),
				mcp.Enum(dialectEnum...),
			),
		),
		handleParseSQL,
	)

	s.mcpSrv.AddTool(
		newTool("extract_metadata", "Extract SQL metadata",
			"Use this when the user wants the tables, columns, and functions a SQL query references "+
				"(e.g. for lineage or impact analysis). Returns {tables, columns, functions}.",
			toolMeta(cfg, "Extracting tables and columns…", "Extracted SQL metadata", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to analyze"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing")),
				mcp.Enum(dialectEnum...),
			),
		),
		handleExtractMetadata,
	)

	s.mcpSrv.AddTool(
		newTool("security_scan", "Scan SQL for injection",
			"Use this when the user wants SQL checked for injection patterns: tautologies, UNION attacks, "+
				"stacked queries, comment bypasses, and more. Returns findings with severity counts.",
			toolMeta(cfg, "Scanning SQL for injection patterns…", "Scanned SQL", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to scan"),
			),
		),
		handleSecurityScan,
	)

	s.mcpSrv.AddTool(
		newTool("lint_sql", "Lint SQL",
			"Use this for SQL lint feedback. The default core profile applies the same 10 rules as `gosqlx lint`: "+
				"L001 trailing whitespace, L002 mixed indentation, L003 consecutive blank lines, "+
				"L004 indentation depth, L005 line length (>100), L006 column alignment, L007 keyword case (upper), "+
				"L008 comma placement (trailing), L009 aliasing consistency, L010 redundant whitespace. "+
				"The full profile adds safety, performance and naming checks (L011-L030). "+
				"Returns {violation_count, violations, error_count, warning_count, info_count, passed} and parse_error when the SQL does not parse. "+
				"passed follows the `gosqlx lint` exit code: false for a parse error or an error-severity violation; warnings and info do not fail "+
				"(the CLI fails warnings only with --fail-on-warn).",
			toolMeta(cfg, "Linting SQL…", "Linted SQL", false),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to lint"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing")),
				mcp.Enum(dialectEnum...),
			),
			mcp.WithString("profile",
				mcp.Description("Choose core for style rules L001-L010 or full for all rules L001-L030."),
				mcp.Enum("core", "full"),
				mcp.DefaultString("core"),
			),
		),
		handleLintSQL,
	)

	s.mcpSrv.AddTool(
		newTool("analyze_sql", "Analyze SQL",
			"Use this when the user wants a complete review of a SQL query. Runs validate, parse, metadata, "+
				"security, lint, and format and returns one composite report; "+
				"hosts that support MCP Apps render it as an interactive report.",
			toolMeta(cfg, "Analyzing SQL…", "Analyzed SQL", true),
			mcp.WithString("sql",
				mcp.Required(),
				mcp.Description("The SQL string to analyze"),
			),
			mcp.WithString("dialect",
				mcp.Description(dialectDescription("Default: generic parsing")),
				mcp.Enum(dialectEnum...),
			),
		),
		handleAnalyzeSQL,
	)
}
