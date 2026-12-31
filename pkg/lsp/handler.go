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

package lsp

import (
	"encoding/json"
	stderrors "errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/highlight"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	lintkeywords "github.com/ajitpratap0/GoSQLX/pkg/linter/rules/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Handler processes LSP requests and notifications.
//
// Handler implements all LSP protocol handlers for the GoSQLX language server.
// It coordinates between the LSP protocol layer, document management, and the
// GoSQLX SQL parser to provide comprehensive code intelligence features.
//
// # Supported LSP Methods
//
// Lifecycle:
//   - initialize: Server initialization and capability negotiation
//   - initialized: Confirmation of successful initialization
//   - shutdown: Graceful shutdown preparation
//   - exit: Final shutdown notification
//
// Text Synchronization:
//   - textDocument/didOpen: Document opened in editor
//   - textDocument/didChange: Document content modified (incremental sync supported)
//   - textDocument/didClose: Document closed in editor
//   - textDocument/didSave: Document saved to disk
//
// Code Intelligence:
//   - textDocument/definition and textDocument/references: Local SQL symbols
//   - textDocument/prepareRename and textDocument/rename: Single-file rename
//   - textDocument/hover: Show keyword documentation (60+ SQL keywords)
//   - textDocument/completion: Auto-complete keywords and snippets (100+ items)
//   - textDocument/formatting: Format SQL with intelligent indentation
//   - textDocument/documentSymbol: Outline view of SQL statements
//   - textDocument/signatureHelp: Function parameter help (20+ functions)
//   - textDocument/codeAction: Quick fixes for common errors
//
// Diagnostics:
//   - textDocument/publishDiagnostics: Real-time syntax error reporting
//
// # Keyword Documentation
//
// The handler provides hover documentation for SQL keywords including:
//   - Core DML: SELECT, INSERT, UPDATE, DELETE, MERGE
//   - DDL: CREATE, ALTER, DROP, TRUNCATE
//   - JOINs: INNER, LEFT, RIGHT, FULL OUTER, CROSS, NATURAL
//   - Clauses: WHERE, GROUP BY, HAVING, ORDER BY, LIMIT, OFFSET
//   - CTEs: WITH, RECURSIVE
//   - Set Operations: UNION, EXCEPT, INTERSECT
//   - Window Functions: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, etc.
//   - Aggregates: COUNT, SUM, AVG, MIN, MAX
//   - Advanced: ROLLUP, CUBE, GROUPING SETS, PARTITION BY
//
// # Completion Features
//
// Auto-completion includes:
//   - 100+ SQL keywords with context-appropriate filtering
//   - 22 code snippets for common SQL patterns
//   - Trigger characters: space, dot, opening parenthesis
//   - Prefix-based filtering for fast results
//
// Snippet examples:
//   - "sel" → Complete SELECT statement template
//   - "cte" → Common Table Expression with RECURSIVE option
//   - "window" → Window function with PARTITION BY and ORDER BY
//   - "merge" → MERGE statement with MATCHED/NOT MATCHED clauses
//
// # Error Handling
//
// The handler provides sophisticated error reporting:
//   - Position extraction from GoSQLX structured errors
//   - Fallback regex patterns for unstructured error messages
//   - Error code propagation for diagnostic categorization
//   - Precise error ranges for IDE underlining
//
// # Document Size Limits
//
// Documents are subject to size limits for performance:
//   - MaxDocumentSize (5MB): Documents larger than this skip validation
//   - Warning message sent to client for oversized documents
//   - Documents still opened but diagnostics disabled
//
// # Thread Safety
//
// Handler operations are thread-safe through:
//   - DocumentManager's read/write locking
//   - Immutable keyword and snippet data structures
//   - No shared mutable state between requests
type Handler struct {
	server         *Server
	keywords       *keywords.Keywords
	debounceMu     sync.Mutex
	debounceTimers map[string]*time.Timer

	// dialectMu guards settings and format, which are set from the client's
	// initializationOptions or workspace/didChangeConfiguration and read by
	// every feature that tokenizes, parses or offers keywords (see dialect.go).
	dialectMu sync.RWMutex
	settings  diagnosticSettings
	format    formatSettings

	// publishMu serialises the settings check and publication so
	// diagnostics computed under superseded diagnostic settings
	// can never be published after the ones that replace them.
	publishMu sync.Mutex

	// semanticRefresh records whether the client advertised
	// workspace.semanticTokens.refreshSupport in initialize.
	semanticRefresh atomic.Bool

	// dialectSetting is the dialect value last configured by the client
	// (initializationOptions or gosqlx.dialect), as written; see
	// noteDialectSetting.
	dialectSetting atomic.Pointer[string]
}

// NewHandler creates a new LSP request handler.
//
// This constructor initializes the handler with a reference to the server
// and sets up the SQL keywords database for hover documentation and completion.
//
// The handler starts with DialectGeneric for maximum SQL compatibility across
// PostgreSQL, MySQL, SQL Server, Oracle, and SQLite dialects. A client selects
// another dialect via initializationOptions.dialect or, at runtime, via
// workspace/didChangeConfiguration (see dialect.go).
//
// Parameters:
//   - server: The LSP server instance that owns this handler
//
// Returns a fully initialized Handler ready to process LSP requests.
func NewHandler(server *Server) *Handler {
	files := &lintConfigFiles{warn: func(message string) {
		server.Logger().Print(message)
		server.SendNotification("window/showMessage", ShowMessageParams{Type: MessageWarning, Message: message})
	}}
	return &Handler{
		server:         server,
		keywords:       keywords.New(keywords.DialectGeneric, true),
		debounceTimers: make(map[string]*time.Timer),
		settings:       diagnosticSettings{dialect: keywords.DialectGeneric, profile: "off", files: files},
	}
}

var errMethodNotFound = stderrors.New("method not found")

// HandleRequest processes an LSP request and returns a result
func (h *Handler) HandleRequest(method string, params json.RawMessage) (any, error) {
	switch method {
	case "initialize":
		return h.handleInitialize(params)
	case "shutdown":
		return h.handleShutdown()
	case "textDocument/definition", "textDocument/references", "textDocument/prepareRename", "textDocument/rename":
		return h.navigation(method, params)
	case "textDocument/hover":
		return h.handleHover(params)
	case "textDocument/completion":
		return h.handleCompletion(params)
	case "textDocument/formatting":
		return h.handleFormatting(params)
	case "textDocument/documentSymbol":
		return h.handleDocumentSymbol(params)
	case "textDocument/signatureHelp":
		return h.handleSignatureHelp(params)
	case "textDocument/codeAction":
		return h.handleCodeAction(params)
	case "textDocument/semanticTokens/full":
		var semParams SemanticTokensParams
		if err := json.Unmarshal(params, &semParams); err != nil {
			return nil, err
		}
		return h.handleSemanticTokensFull(semParams)
	default:
		return nil, fmt.Errorf("%w: %s", errMethodNotFound, method)
	}
}

// HandleNotification processes an LSP notification
func (h *Handler) HandleNotification(method string, params json.RawMessage) {
	switch method {
	case "initialized":
		h.handleInitialized()
	case "exit":
		h.handleExit()
	case "textDocument/didOpen":
		h.handleDidOpen(params)
	case "textDocument/didChange":
		h.handleDidChange(params)
	case "textDocument/didClose":
		h.handleDidClose(params)
	case "textDocument/didSave":
		h.handleDidSave(params)
	case "workspace/didChangeConfiguration":
		h.handleDidChangeConfiguration(params)
	case "workspace/didChangeWatchedFiles":
		h.handleDidChangeWatchedFiles(params)
	}
}

// handleInitialize handles the initialize request
func (h *Handler) handleInitialize(params json.RawMessage) (*InitializeResult, error) {
	var initParams InitializeParams
	if err := json.Unmarshal(params, &initParams); err != nil {
		return nil, err
	}

	h.server.Logger().Printf("Initialize request from client, rootURI: %s", initParams.RootURI)
	h.settings.files.setFolders(&initParams)
	initDialect, dialectErr := dialectFromInitOptions(initParams.InitializationOptions)
	h.setDialect(initDialect)
	h.configure("", initParams.InitializationOptions)
	h.noteDialectSetting(initDialectName(initParams.InitializationOptions))
	h.warnUnknownDialect(dialectErr)
	if ws := initParams.Capabilities.Workspace; ws != nil && ws.SemanticTokens != nil {
		h.semanticRefresh.Store(ws.SemanticTokens.RefreshSupport)
	}

	posEnc := h.negotiatePositionEncoding(initParams.Capabilities.General.PositionEncodings)
	var renameProvider any = true
	if initParams.Capabilities.TextDocument.Rename.PrepareSupport {
		renameProvider = RenameOptions{PrepareProvider: true}
	}

	return &InitializeResult{
		Capabilities: ServerCapabilities{
			PositionEncoding: posEnc,
			TextDocumentSync: &TextDocumentSyncOptions{
				OpenClose: true,
				Change:    SyncIncremental, // Support incremental updates for better performance
				Save: &SaveOptions{
					IncludeText: true,
				},
			},
			CompletionProvider: &CompletionOptions{
				TriggerCharacters: []string{" ", ".", "("},
				ResolveProvider:   false,
			},
			HoverProvider:      true,
			DefinitionProvider: true, ReferencesProvider: true, RenameProvider: renameProvider,
			DocumentFormattingProvider: true,
			DocumentSymbolProvider:     true,
			SignatureHelpProvider: &SignatureHelpOptions{
				TriggerCharacters:   []string{"(", ","},
				RetriggerCharacters: []string{","},
			},
			CodeActionProvider: &CodeActionOptions{
				CodeActionKinds: []CodeActionKind{CodeActionQuickFix},
			},
			SemanticTokensProvider: &SemanticTokensOptions{
				Legend: semanticTokensLegend(),
				Full:   true,
				Range:  false,
			},
		},
		ServerInfo: &ServerInfo{
			Name:    "gosqlx-lsp",
			Version: gosqlx.Version,
		},
	}, nil
}

// handleInitialized is called when the client confirms initialization
func (h *Handler) handleInitialized() {
	h.server.Logger().Println("Client initialized")
}

// handleShutdown handles the shutdown request
func (h *Handler) handleShutdown() (*ShutdownResult, error) {
	h.server.Logger().Println("Shutdown requested")
	return &ShutdownResult{}, nil
}

// handleExit handles the exit notification
func (h *Handler) handleExit() {
	h.server.Logger().Println("Exit notification received")
	h.server.SetShutdown()
}

// handleDidOpen handles document open notifications
func (h *Handler) handleDidOpen(params json.RawMessage) {
	var p DidOpenTextDocumentParams
	if err := json.Unmarshal(params, &p); err != nil {
		h.server.Logger().Printf("textDocument/didOpen: failed to parse params: %v (raw: %s)", err, truncateForLog(params))
		h.sendParseError("didOpen", err)
		return
	}

	h.server.Logger().Printf("Document opened: %s", p.TextDocument.URI)
	h.cancelValidation(p.TextDocument.URI)

	// Check document size limit
	if len(p.TextDocument.Text) > h.server.MaxDocumentSizeBytes() {
		h.server.Logger().Printf("Document too large: %d bytes (max: %d)", len(p.TextDocument.Text), h.server.MaxDocumentSizeBytes())
		h.server.SendNotification("window/showMessage", ShowMessageParams{
			Type:    MessageWarning,
			Message: fmt.Sprintf("Document is too large for full analysis (%d bytes, max %d bytes)", len(p.TextDocument.Text), h.server.MaxDocumentSizeBytes()),
		})
		// Still open the document but skip validation
		h.server.Documents().Open(
			p.TextDocument.URI,
			p.TextDocument.LanguageID,
			p.TextDocument.Version,
			p.TextDocument.Text,
		)
		return
	}

	h.server.Documents().Open(
		p.TextDocument.URI,
		p.TextDocument.LanguageID,
		p.TextDocument.Version,
		p.TextDocument.Text,
	)

	// Validate and publish diagnostics
	h.validateDocument(p.TextDocument.URI, p.TextDocument.Text, p.TextDocument.Version)
}

// handleDidChange handles document change notifications
func (h *Handler) handleDidChange(params json.RawMessage) {
	var p DidChangeTextDocumentParams
	if err := json.Unmarshal(params, &p); err != nil {
		h.server.Logger().Printf("textDocument/didChange: failed to parse params: %v (raw: %s)", err, truncateForLog(params))
		h.sendParseError("didChange", err)
		return
	}

	h.server.Logger().Printf("Document changed: %s (version %d)", p.TextDocument.URI, p.TextDocument.Version)

	h.cancelValidation(p.TextDocument.URI)
	h.server.Documents().Update(
		p.TextDocument.URI,
		p.TextDocument.Version,
		p.ContentChanges,
	)

	// Get updated content for size check and debounced validation
	content, ok := h.server.Documents().GetContent(p.TextDocument.URI)
	if !ok {
		return
	}

	// Check document size limit after update
	if len(content) > h.server.MaxDocumentSizeBytes() {
		h.server.Logger().Printf("Document too large after change: %d bytes (max: %d)", len(content), h.server.MaxDocumentSizeBytes())
		// Clear diagnostics but don't validate
		h.server.SendNotification("textDocument/publishDiagnostics", PublishDiagnosticsParams{
			URI:         p.TextDocument.URI,
			Version:     p.TextDocument.Version,
			Diagnostics: []Diagnostic{},
		})
		return
	}

	// Keep the timer registered until publication so a save, edit, close or
	// configuration change can supersede even an already running validation.
	uri := p.TextDocument.URI
	version := p.TextDocument.Version
	cfg := h.diagnosticSettings()
	h.debounceMu.Lock()
	var timer *time.Timer
	timer = time.AfterFunc(300*time.Millisecond, func() {
		// Timer callbacks run outside the server loop's recover; a panic here
		// would otherwise terminate the process.
		defer func() {
			if value := recover(); value != nil {
				h.server.Logger().Printf("Panic validating %s: %v\n%s", uri, value, debug.Stack())
			}
		}()
		diagnostics := cfg.diagnostics(uri, content, h.utf8Pos())
		h.debounceMu.Lock()
		defer h.debounceMu.Unlock()
		if h.debounceTimers[uri] != timer {
			return
		}
		delete(h.debounceTimers, uri)
		h.publishDiagnostics(uri, version, cfg, diagnostics)
	})
	h.debounceTimers[uri] = timer
	h.debounceMu.Unlock()
}

func (h *Handler) cancelValidation(uri string) {
	h.debounceMu.Lock()
	defer h.debounceMu.Unlock()
	if t := h.debounceTimers[uri]; t != nil {
		t.Stop()
		delete(h.debounceTimers, uri)
	}
}

// handleDidClose handles document close notifications
func (h *Handler) handleDidClose(params json.RawMessage) {
	var p DidCloseTextDocumentParams
	if err := json.Unmarshal(params, &p); err != nil {
		h.server.Logger().Printf("textDocument/didClose: failed to parse params: %v (raw: %s)", err, truncateForLog(params))
		h.sendParseError("didClose", err)
		return
	}

	h.server.Logger().Printf("Document closed: %s", p.TextDocument.URI)

	h.cancelValidation(p.TextDocument.URI)
	h.server.Documents().Close(p.TextDocument.URI)

	// Clear diagnostics for closed document
	h.server.SendNotification("textDocument/publishDiagnostics", PublishDiagnosticsParams{
		URI:         p.TextDocument.URI,
		Diagnostics: []Diagnostic{},
	})
}

// handleDidSave handles document save notifications
func (h *Handler) handleDidSave(params json.RawMessage) {
	// Distinguish an omitted snapshot from saving an empty document.
	var p struct {
		TextDocument TextDocumentIdentifier `json:"textDocument"`
		Text         *string                `json:"text"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		h.server.Logger().Printf("textDocument/didSave: failed to parse params: %v (raw: %s)", err, truncateForLog(params))
		h.sendParseError("didSave", err)
		return
	}

	h.server.Logger().Printf("Document saved: %s", p.TextDocument.URI)

	uri := p.TextDocument.URI
	docs := h.server.Documents()
	doc, open := docs.Get(uri)
	if !open && p.Text == nil {
		return
	}
	h.cancelValidation(uri)
	var content string
	if p.Text != nil {
		content = *p.Text
		// Later profile changes must recheck the same snapshot as this save.
		if open && doc.Content != content {
			docs.Update(uri, doc.Version, []TextDocumentContentChangeEvent{{Text: content}})
		}
	} else {
		content = doc.Content
	}
	if len(content) > h.server.MaxDocumentSizeBytes() {
		h.server.SendNotification("textDocument/publishDiagnostics", PublishDiagnosticsParams{
			URI:         uri,
			Diagnostics: []Diagnostic{},
		})
		return
	}
	h.validateDocument(uri, content, 0)
}

// validateDocument parses the SQL and publishes diagnostics
func (h *Handler) validateDocument(uri, content string, version int) {
	cfg := h.diagnosticSettings()
	h.publishDiagnostics(uri, version, cfg, cfg.diagnostics(uri, content, h.utf8Pos()))
}

func (cfg diagnosticSettings) diagnostics(uri, content string, utf8Pos bool) []Diagnostic {
	if cfg.disabled {
		return nil
	}
	_, errs := parseWithRecoveryForDialect(content, cfg.dialect)
	if len(errs) != 0 {
		return buildDiagnostics(content, errs, utf8Pos)
	}
	if cfg.profile != "off" {
		return cfg.lint(uri, content, utf8Pos)
	}
	return nil
}

func (h *Handler) publishDiagnostics(uri string, version int, cfg diagnosticSettings, diagnostics []Diagnostic) {
	if diagnostics == nil {
		// Publish an empty (non-nil) slice so the JSON stays "diagnostics":[].
		diagnostics = []Diagnostic{}
	}

	// Publish diagnostics, unless settings changed while parsing: the
	// settings change re-validates every open document (see
	// revalidateOpenDocuments), and that result must not be overwritten.
	h.publishMu.Lock()
	defer h.publishMu.Unlock()
	if h.diagnosticSettings() != cfg {
		h.server.Logger().Printf("Dropped diagnostics for %s: settings changed during validation", uri)
		return
	}
	h.server.SendNotification("textDocument/publishDiagnostics", PublishDiagnosticsParams{
		URI:         uri,
		Version:     version,
		Diagnostics: diagnostics,
	})

	h.server.Logger().Printf("Published %d diagnostics for %s", len(diagnostics), uri)
}

// sendParseError sends an error message to the client when notification parsing fails
func (h *Handler) sendParseError(method string, err error) {
	h.server.SendNotification("window/showMessage", ShowMessageParams{
		Type:    MessageWarning,
		Message: fmt.Sprintf("GoSQLX LSP: Failed to process %s notification: %v", method, err),
	})
}

// Position extraction patterns for GoSQLX error messages
var (
	// Matches patterns like "at line 5, column 10" or "line 5 column 10"
	lineColPattern = regexp.MustCompile(`(?i)(?:at\s+)?line\s+(\d+)(?:,?\s*column\s+(\d+))?`)
	// Matches patterns like "position 42" or "at position 42"
	positionPattern = regexp.MustCompile(`(?i)(?:at\s+)?position\s+(\d+)`)
	// Matches patterns like "[1:5]" (line:column)
	bracketPattern = regexp.MustCompile(`\[(\d+):(\d+)\]`)
)

// buildDiagnostics converts recovery errors into diagnostics. The document is
// split into lines exactly once, regardless of how many errors there are, so
// the cost is O(len(content) + len(errs)) rather than O(len(content) * len(errs)).
// It returns nil when errs is empty.
func buildDiagnostics(content string, errs []error, utf8Pos bool) []Diagnostic {
	if len(errs) == 0 {
		return nil
	}
	lines := strings.Split(content, "\n")
	diagnostics := make([]Diagnostic, 0, len(errs))
	for i, err := range errs {
		diagnostics = append(diagnostics, createDiagnosticFromError(content, lines, err, i, utf8Pos))
	}
	return diagnostics
}

// createDiagnosticFromError creates a diagnostic from an error. lines must be
// strings.Split(content, "\n"); callers converting many errors share one split.
func createDiagnosticFromError(content string, lines []string, err error, defaultLine int, utf8Pos bool) Diagnostic {
	var line, char int
	var code any
	errMsg := err.Error()

	// Extract position from recovery ParseError if available
	if pe, ok := err.(*parser.ParseError); ok {
		line = max(pe.Line-1, 0)
		char = max(pe.Column-1, 0)
		errMsg = pe.Msg
	} else if e, ok := err.(*errors.Error); ok {
		// Use position from structured error (convert to 0-based)
		line = max(e.Location.Line-1, 0)
		char = max(e.Location.Column-1, 0)
		// Extract error code
		code = string(e.Code)
		// Use the cleaner message without context
		errMsg = e.Message
	} else if l, c, ok := wrappedErrorPosition(err, errMsg); ok {
		// A gosqlx-wrapped structured error: read the position from the
		// struct rather than parsing it back out of the message, which is
		// kept as is.
		line, char = l, c
	} else {
		// Fallback to regex extraction for non-structured errors
		line, char = extractPositionFromError(errMsg, content, defaultLine)
	}

	// Calculate end position (end of line or reasonable span)
	endChar := char + 1
	if line < len(lines) {
		// Extend to end of word or reasonable span
		lineContent := lines[line]
		if char < len(lineContent) {
			// Find end of current word/token
			end := char
			for end < len(lineContent) && !isWhitespace(lineContent[end]) {
				end++
			}
			if end > char {
				endChar = end
			} else {
				endChar = len(lineContent)
			}
		} else {
			endChar = len(lineContent)
		}
	}

	// char/endChar are byte offsets; LSP positions are UTF-16 code units
	// (or bytes when the client negotiated positionEncoding utf-8).
	if line < len(lines) {
		char = byteToCol(lines[line], char, utf8Pos)
		endChar = byteToCol(lines[line], endChar, utf8Pos)
	}

	return Diagnostic{
		Range: Range{
			Start: Position{Line: line, Character: char},
			End:   Position{Line: line, Character: endChar},
		},
		Severity: SeverityError,
		Code:     code,
		Source:   "gosqlx",
		Message:  errMsg,
	}
}

// extractPositionFromError attempts to extract line and column from error message
func extractPositionFromError(errMsg, content string, defaultLine int) (line, char int) {
	line = defaultLine
	char = 0

	// Try line:column pattern first (e.g., "at line 5, column 10")
	if matches := lineColPattern.FindStringSubmatch(errMsg); len(matches) >= 2 {
		if l, err := strconv.Atoi(matches[1]); err == nil {
			line = max(
				// Convert to 0-based
				l-1, 0)
		}
		if len(matches) >= 3 && matches[2] != "" {
			if c, err := strconv.Atoi(matches[2]); err == nil {
				char = max(
					// Convert to 0-based
					c-1, 0)
			}
		}
		return
	}

	// Try bracket pattern (e.g., "[1:5]")
	if matches := bracketPattern.FindStringSubmatch(errMsg); len(matches) >= 3 {
		if l, err := strconv.Atoi(matches[1]); err == nil {
			line = max(l-1, 0)
		}
		if c, err := strconv.Atoi(matches[2]); err == nil {
			char = max(c-1, 0)
		}
		return
	}

	// Try absolute position pattern (e.g., "position 42")
	if matches := positionPattern.FindStringSubmatch(errMsg); len(matches) >= 2 {
		if pos, err := strconv.Atoi(matches[1]); err == nil {
			line, char = offsetToLineColumn(content, pos)
		}
		return
	}

	return
}

// offsetToLineColumn converts an absolute offset to line and column
func offsetToLineColumn(content string, offset int) (line, col int) {
	if offset < 0 {
		return 0, 0
	}
	if offset >= len(content) {
		offset = len(content) - 1
		if offset < 0 {
			return 0, 0
		}
	}

	line = 0
	col = 0
	for i := 0; i < offset && i < len(content); i++ {
		if content[i] == '\n' {
			line++
			col = 0
		} else {
			col++
		}
	}
	return
}

// isWhitespace returns true if c is a whitespace character
func isWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// handleHover provides hover information for SQL keywords.
//
// When the user hovers over a SQL keyword in their editor, this handler
// returns markdown-formatted documentation with syntax examples.
//
// The handler supports 60+ SQL keywords across all major categories:
//   - Core DML: SELECT, INSERT, UPDATE, DELETE
//   - JOINs: INNER, LEFT, RIGHT, FULL OUTER, CROSS
//   - Clauses: WHERE, GROUP BY, HAVING, ORDER BY
//   - CTEs: WITH, RECURSIVE
//   - Window Functions: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD
//   - Set Operations: UNION, EXCEPT, INTERSECT
//   - Advanced: ROLLUP, CUBE, GROUPING SETS
//
// Returns:
//   - Hover with markdown documentation if keyword found
//   - Empty Hover if position is not on a keyword
//   - Error if document not found or params invalid
func (h *Handler) handleHover(params json.RawMessage) (*Hover, error) {
	var p TextDocumentPositionParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	doc, ok := h.server.Documents().Get(p.TextDocument.URI)
	if !ok {
		// Return empty hover response instead of nil for proper LSP compliance
		return &Hover{}, nil
	}

	// Get word at position
	word := doc.GetWordAtPosition(p.Position)
	if word == "" {
		return &Hover{}, nil
	}

	// Look up keyword documentation, then the configured dialect's own
	// keywords (none for the generic dialect).
	upper := strings.ToUpper(word)
	doc_text := getKeywordDocumentation(upper)
	if doc_text == "" {
		doc_text = dialectKeywordHover(upper, h.currentDialect())
	}
	if doc_text == "" {
		return &Hover{}, nil
	}

	return &Hover{
		Contents: MarkupContent{
			Kind:  Markdown,
			Value: doc_text,
		},
	}, nil
}

// handleCompletion provides completion suggestions for SQL keywords and snippets.
//
// This handler implements intelligent auto-completion that helps users write
// SQL faster with less typing. It provides context-aware suggestions based on
// the current cursor position and partial input.
//
// Features:
//   - 100+ SQL keywords with descriptions
//   - 22 code snippets for common SQL patterns
//   - Prefix-based filtering for fast results
//   - Trigger characters: space, dot, opening parenthesis
//   - Result limiting (max 100 items) for performance
//
// The completion list includes:
//   - Keywords: DML, DDL, JOINs, clauses, functions
//   - Functions: Aggregates, window functions, string/date functions
//   - Snippets: Complete statement templates with placeholders
//
// Returns:
//   - CompletionList with filtered items based on current input
//   - Empty list if no matches or document not found
//   - IsIncomplete=true if results were truncated
func (h *Handler) handleCompletion(params json.RawMessage) (*CompletionList, error) {
	var p CompletionParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	doc, ok := h.server.Documents().Get(p.TextDocument.URI)
	if !ok {
		return &CompletionList{Items: []CompletionItem{}}, nil
	}

	// Get partial word at position for filtering
	word := doc.GetWordAtPosition(p.Position)
	prefix := strings.ToUpper(word)
	lowerPrefix := strings.ToLower(word)

	// Keywords first, then the configured dialect's own keywords (none for
	// generic), then snippets (matched on the lowercase prefix). Collection
	// stops at maxCompletionItems: later matches would be cut anyway, so the
	// list is the first maxCompletionItems matches in that order and it is
	// incomplete exactly when that many matched.
	// The slice is allocated on the first match, so a request that matches
	// nothing (or few items) does not pay for maxCompletionItems entries.
	var items []CompletionItem
	add := func(item CompletionItem) {
		if items == nil {
			items = make([]CompletionItem, 0, completionInitialCap)
		}
		items = append(items, item)
	}
	for i := range sqlKeywords {
		if len(items) == maxCompletionItems {
			break
		}
		if prefix == "" || strings.HasPrefix(sqlKeywordLabelsUpper[i], prefix) {
			add(sqlKeywords[i])
		}
	}
	for _, kw := range dialectKeywordCompletions[h.currentDialect()] {
		if len(items) == maxCompletionItems {
			break
		}
		if prefix == "" || strings.HasPrefix(kw.Label, prefix) {
			add(kw)
		}
	}
	for i := range sqlSnippets {
		if len(items) == maxCompletionItems {
			break
		}
		if lowerPrefix == "" || strings.HasPrefix(sqlSnippetLabelsLower[i], lowerPrefix) {
			add(sqlSnippets[i])
		}
	}

	if items == nil {
		items = []CompletionItem{}
	}
	return &CompletionList{
		IsIncomplete: len(items) >= maxCompletionItems,
		Items:        items,
	}, nil
}

// maxCompletionItems caps a completion list; a list cut there is reported
// as incomplete.
const maxCompletionItems = 100

// completionInitialCap is the first allocation for a non-empty completion
// list; append grows it up to maxCompletionItems when more items match.
const completionInitialCap = 32

// sqlKeywordLabelsUpper and sqlSnippetLabelsLower hold, index for index, the
// upper-case keyword labels and lower-case snippet labels completion matches
// prefixes against, so a request does not re-case every label. Built once;
// read-only afterwards.
var (
	sqlKeywordLabelsUpper = completionLabels(sqlKeywords, strings.ToUpper)
	sqlSnippetLabelsLower = completionLabels(sqlSnippets, strings.ToLower)
)

// completionLabels returns fold(item.Label) for each item, in order.
func completionLabels(items []CompletionItem, fold func(string) string) []string {
	labels := make([]string, len(items))
	for i, item := range items {
		labels[i] = fold(item.Label)
	}
	return labels
}

// handleFormatting formats the SQL document with intelligent indentation.
//
// This handler provides SQL code formatting to improve readability and
// maintain consistent style across SQL files. The formatter applies
// intelligent rules for clause alignment and keyword positioning.
//
// Formatting Features:
//   - Keyword normalization (uppercase/lowercase based on config)
//   - Intelligent indentation for nested clauses
//   - Clause alignment (SELECT, FROM, WHERE, etc. on new lines)
//   - AND/OR operator indentation
//   - JOIN clause alignment
//   - GROUP BY, ORDER BY, HAVING clause formatting
//   - Configurable tab size and spaces vs. tabs
//   - Optional final newline insertion
//
// Configuration Options (from FormattingOptions):
//   - TabSize: Number of spaces per indentation level
//   - InsertSpaces: Use spaces (true) or tabs (false)
//   - InsertFinalNewline: Add newline at end of file
//   - TrimTrailingWhitespace: Remove trailing spaces
//
// The client's gosqlx.format.indentSize setting takes precedence over TabSize,
// and gosqlx.format.uppercaseKeywords selects keyword case.
//
// Returns:
//   - Array of TextEdit to replace entire document with formatted version
//   - Empty array if formatting produces no changes
//   - Error if document not found or formatting fails
func (h *Handler) handleFormatting(params json.RawMessage) ([]TextEdit, error) {
	var p DocumentFormattingParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	content, ok := h.server.Documents().GetContent(p.TextDocument.URI)
	if !ok {
		return nil, nil
	}

	// Format the SQL using the full AST-based formatter
	opts := gosqlx.DefaultFormatOptions()
	settings := h.formatSettings()
	if settings.indent > 0 {
		p.Options.InsertSpaces, p.Options.TabSize = true, settings.indent
	}
	if p.Options.InsertSpaces {
		opts.IndentSize = p.Options.TabSize
	}
	dialect := h.currentDialect()
	formatted, err := formatForDialect(content, opts, dialect)
	if err != nil {
		formatted, err = formattingFallback(content, p.Options, err)
		if err != nil {
			return nil, err
		}
	} else if settings.lowercase {
		formatted, err = lowercaseKeywords(formatted, dialect)
		if err != nil {
			return nil, err
		}
	}
	if formatted == content {
		return []TextEdit{}, nil
	}

	// Calculate the full document range
	endLine := strings.Count(content, "\n")
	endChar := colLen(content[strings.LastIndexByte(content, '\n')+1:], h.utf8Pos())

	return []TextEdit{
		{
			Range: Range{
				Start: Position{Line: 0, Character: 0},
				End:   Position{Line: endLine, Character: endChar},
			},
			NewText: formatted,
		},
	}, nil
}

// lowercaseKeywords writes the keywords of formatted SQL in lower case. It uses
// the linter's keyword case rule, which leaves names, strings and comments alone.
func lowercaseKeywords(sql string, d keywords.SQLDialect) (string, error) {
	var rule linter.Rule = lintkeywords.NewKeywordCaseRule(lintkeywords.CaseLower)
	if !usesDefaultPipeline(d) {
		rule = lintkeywords.NewKeywordCaseRule(lintkeywords.CaseLower).WithDialect(d)
	}
	return rule.Fix(sql, nil)
}

// formattingFallback tolerates incomplete SQL while preserving semantic
// rendering errors, which must reach the client rather than yield a misleading edit.
func formattingFallback(content string, opts FormattingOptions, err error) (string, error) {
	if !stderrors.Is(err, gosqlx.ErrSyntax) && !stderrors.Is(err, gosqlx.ErrTokenize) {
		return "", fmt.Errorf("formatting failed: %w", err)
	}
	return formatSQL(content, opts), nil
}

// formatSQL provides basic SQL formatting
func formatSQL(sql string, opts FormattingOptions) string {
	// Basic SQL formatter - normalize whitespace and keyword casing
	lines := strings.Split(sql, "\n")
	var result []string

	indent := ""
	if opts.InsertSpaces {
		indent = strings.Repeat(" ", opts.TabSize)
	} else {
		indent = "\t"
	}

	currentIndent := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		upper := strings.ToUpper(trimmed)

		// Adjust indent based on keywords
		if strings.HasPrefix(upper, "SELECT") ||
			strings.HasPrefix(upper, "INSERT") ||
			strings.HasPrefix(upper, "UPDATE") ||
			strings.HasPrefix(upper, "DELETE") ||
			strings.HasPrefix(upper, "CREATE") ||
			strings.HasPrefix(upper, "DROP") ||
			strings.HasPrefix(upper, "ALTER") ||
			strings.HasPrefix(upper, "WITH") {
			currentIndent = ""
		} else if strings.HasPrefix(upper, "FROM") ||
			strings.HasPrefix(upper, "WHERE") ||
			strings.HasPrefix(upper, "SET") ||
			strings.HasPrefix(upper, "VALUES") {
			currentIndent = ""
		} else if strings.HasPrefix(upper, "AND") ||
			strings.HasPrefix(upper, "OR") {
			currentIndent = indent
		} else if strings.HasPrefix(upper, "JOIN") ||
			strings.HasPrefix(upper, "LEFT") ||
			strings.HasPrefix(upper, "RIGHT") ||
			strings.HasPrefix(upper, "INNER") ||
			strings.HasPrefix(upper, "OUTER") ||
			strings.HasPrefix(upper, "CROSS") {
			currentIndent = ""
		} else if strings.HasPrefix(upper, "GROUP") ||
			strings.HasPrefix(upper, "ORDER") ||
			strings.HasPrefix(upper, "HAVING") ||
			strings.HasPrefix(upper, "LIMIT") {
			currentIndent = ""
		}

		result = append(result, currentIndent+trimmed)
	}

	formatted := strings.Join(result, "\n")

	if opts.InsertFinalNewline && !strings.HasSuffix(formatted, "\n") {
		formatted += "\n"
	}

	return formatted
}

// keywordDocs maps SQL keywords to their hover documentation. It is built once
// at package init and is read-only afterwards; never mutate it.
var keywordDocs = map[string]string{
	"SELECT":     "**SELECT** - Retrieves data from one or more tables.\n\n```sql\nSELECT column1, column2 FROM table_name;\n```",
	"FROM":       "**FROM** - Specifies the table(s) to retrieve data from.\n\n```sql\nSELECT * FROM users;\n```",
	"WHERE":      "**WHERE** - Filters rows based on a condition.\n\n```sql\nSELECT * FROM users WHERE active = true;\n```",
	"JOIN":       "**JOIN** - Combines rows from two or more tables based on a related column.\n\n```sql\nSELECT * FROM orders JOIN customers ON orders.customer_id = customers.id;\n```",
	"LEFT":       "**LEFT JOIN** - Returns all rows from the left table and matched rows from the right table.\n\n```sql\nSELECT * FROM orders LEFT JOIN customers ON orders.customer_id = customers.id;\n```",
	"RIGHT":      "**RIGHT JOIN** - Returns all rows from the right table and matched rows from the left table.\n\n```sql\nSELECT * FROM orders RIGHT JOIN customers ON orders.customer_id = customers.id;\n```",
	"INNER":      "**INNER JOIN** - Returns rows that have matching values in both tables.\n\n```sql\nSELECT * FROM orders INNER JOIN customers ON orders.customer_id = customers.id;\n```",
	"OUTER":      "**OUTER JOIN** - Returns all rows when there is a match in either table.\n\n```sql\nSELECT * FROM orders FULL OUTER JOIN customers ON orders.customer_id = customers.id;\n```",
	"GROUP":      "**GROUP BY** - Groups rows that have the same values in specified columns.\n\n```sql\nSELECT department, COUNT(*) FROM employees GROUP BY department;\n```",
	"ORDER":      "**ORDER BY** - Sorts the result set by specified columns.\n\n```sql\nSELECT * FROM users ORDER BY name ASC;\n```",
	"HAVING":     "**HAVING** - Filters groups based on a condition (used with GROUP BY).\n\n```sql\nSELECT department, COUNT(*) FROM employees GROUP BY department HAVING COUNT(*) > 5;\n```",
	"LIMIT":      "**LIMIT** - Restricts the number of rows returned.\n\n```sql\nSELECT * FROM users LIMIT 10;\n```",
	"OFFSET":     "**OFFSET** - Skips a specified number of rows before returning results.\n\n```sql\nSELECT * FROM users LIMIT 10 OFFSET 20;\n```",
	"INSERT":     "**INSERT** - Adds new rows to a table.\n\n```sql\nINSERT INTO users (name, email) VALUES ('John', 'john@example.com');\n```",
	"UPDATE":     "**UPDATE** - Modifies existing rows in a table.\n\n```sql\nUPDATE users SET name = 'Jane' WHERE id = 1;\n```",
	"DELETE":     "**DELETE** - Removes rows from a table.\n\n```sql\nDELETE FROM users WHERE id = 1;\n```",
	"CREATE":     "**CREATE** - Creates database objects (tables, indexes, views, etc.).\n\n```sql\nCREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100));\n```",
	"DROP":       "**DROP** - Removes database objects.\n\n```sql\nDROP TABLE users;\n```",
	"ALTER":      "**ALTER** - Modifies database objects.\n\n```sql\nALTER TABLE users ADD COLUMN age INT;\n```",
	"TRUNCATE":   "**TRUNCATE** - Removes all rows from a table quickly.\n\n```sql\nTRUNCATE TABLE logs;\n```",
	"WITH":       "**WITH** - Defines a Common Table Expression (CTE).\n\n```sql\nWITH active_users AS (SELECT * FROM users WHERE active = true)\nSELECT * FROM active_users;\n```",
	"UNION":      "**UNION** - Combines result sets of two queries (removes duplicates).\n\n```sql\nSELECT name FROM employees UNION SELECT name FROM contractors;\n```",
	"EXCEPT":     "**EXCEPT** - Returns rows from the first query that are not in the second.\n\n```sql\nSELECT name FROM employees EXCEPT SELECT name FROM managers;\n```",
	"INTERSECT":  "**INTERSECT** - Returns rows that appear in both queries.\n\n```sql\nSELECT name FROM employees INTERSECT SELECT name FROM managers;\n```",
	"CASE":       "**CASE** - Provides conditional logic in SQL.\n\n```sql\nSELECT name, CASE WHEN age >= 18 THEN 'Adult' ELSE 'Minor' END FROM users;\n```",
	"WHEN":       "**WHEN** - Specifies a condition in a CASE expression.\n\n```sql\nCASE WHEN status = 'active' THEN 'Yes' ELSE 'No' END\n```",
	"THEN":       "**THEN** - Specifies the result when a CASE condition is true.\n\n```sql\nCASE WHEN status = 'active' THEN 'Yes' END\n```",
	"ELSE":       "**ELSE** - Specifies the default result in a CASE expression.\n\n```sql\nCASE WHEN x > 0 THEN 'Positive' ELSE 'Non-positive' END\n```",
	"END":        "**END** - Ends a CASE expression or block.\n\n```sql\nCASE WHEN x > 0 THEN 'Positive' ELSE 'Non-positive' END\n```",
	"AND":        "**AND** - Combines conditions (all must be true).\n\n```sql\nSELECT * FROM users WHERE active = true AND age >= 18;\n```",
	"OR":         "**OR** - Combines conditions (at least one must be true).\n\n```sql\nSELECT * FROM users WHERE status = 'active' OR status = 'pending';\n```",
	"NOT":        "**NOT** - Negates a condition.\n\n```sql\nSELECT * FROM users WHERE NOT deleted;\n```",
	"IN":         "**IN** - Checks if a value matches any value in a list.\n\n```sql\nSELECT * FROM users WHERE status IN ('active', 'pending');\n```",
	"BETWEEN":    "**BETWEEN** - Checks if a value is within a range.\n\n```sql\nSELECT * FROM orders WHERE amount BETWEEN 100 AND 500;\n```",
	"LIKE":       "**LIKE** - Pattern matching with wildcards (% and _).\n\n```sql\nSELECT * FROM users WHERE name LIKE 'John%';\n```",
	"IS":         "**IS** - Tests for NULL values.\n\n```sql\nSELECT * FROM users WHERE deleted_at IS NULL;\n```",
	"NULL":       "**NULL** - Represents a missing or unknown value.\n\n```sql\nSELECT * FROM users WHERE email IS NOT NULL;\n```",
	"AS":         "**AS** - Creates an alias for a column or table.\n\n```sql\nSELECT name AS user_name FROM users u;\n```",
	"DISTINCT":   "**DISTINCT** - Returns only unique values.\n\n```sql\nSELECT DISTINCT status FROM orders;\n```",
	"COUNT":      "**COUNT** - Counts the number of rows.\n\n```sql\nSELECT COUNT(*) FROM users;\n```",
	"SUM":        "**SUM** - Calculates the sum of values.\n\n```sql\nSELECT SUM(amount) FROM orders;\n```",
	"AVG":        "**AVG** - Calculates the average of values.\n\n```sql\nSELECT AVG(salary) FROM employees;\n```",
	"MIN":        "**MIN** - Returns the minimum value.\n\n```sql\nSELECT MIN(price) FROM products;\n```",
	"MAX":        "**MAX** - Returns the maximum value.\n\n```sql\nSELECT MAX(price) FROM products;\n```",
	"OVER":       "**OVER** - Defines a window for window functions.\n\n```sql\nSELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) FROM employees;\n```",
	"PARTITION":  "**PARTITION BY** - Divides rows into partitions for window functions.\n\n```sql\nSELECT dept, name, RANK() OVER (PARTITION BY dept ORDER BY salary) FROM employees;\n```",
	"ROW_NUMBER": "**ROW_NUMBER()** - Assigns unique sequential numbers to rows.\n\n```sql\nSELECT name, ROW_NUMBER() OVER (ORDER BY name) FROM users;\n```",
	"RANK":       "**RANK()** - Assigns ranks with gaps for ties.\n\n```sql\nSELECT name, RANK() OVER (ORDER BY score DESC) FROM players;\n```",
	"DENSE_RANK": "**DENSE_RANK()** - Assigns ranks without gaps for ties.\n\n```sql\nSELECT name, DENSE_RANK() OVER (ORDER BY score DESC) FROM players;\n```",
	"LAG":        "**LAG()** - Accesses data from a previous row.\n\n```sql\nSELECT date, value, LAG(value) OVER (ORDER BY date) AS prev_value FROM metrics;\n```",
	"LEAD":       "**LEAD()** - Accesses data from a following row.\n\n```sql\nSELECT date, value, LEAD(value) OVER (ORDER BY date) AS next_value FROM metrics;\n```",
	"MERGE":      "**MERGE** - Performs INSERT, UPDATE, or DELETE based on conditions.\n\n```sql\nMERGE INTO target USING source ON target.id = source.id\nWHEN MATCHED THEN UPDATE SET target.value = source.value\nWHEN NOT MATCHED THEN INSERT (id, value) VALUES (source.id, source.value);\n```",
	"ROLLUP":     "**ROLLUP** - Creates subtotals and grand totals in GROUP BY.\n\n```sql\nSELECT region, product, SUM(sales) FROM orders GROUP BY ROLLUP(region, product);\n```",
	"CUBE":       "**CUBE** - Creates all possible subtotal combinations in GROUP BY.\n\n```sql\nSELECT region, product, SUM(sales) FROM orders GROUP BY CUBE(region, product);\n```",
	"GROUPING":   "**GROUPING SETS** - Specifies multiple grouping sets in one query.\n\n```sql\nSELECT region, product, SUM(sales) FROM orders GROUP BY GROUPING SETS((region), (product), ());\n```",
	"FETCH":      "**FETCH** - Limits rows returned (SQL standard alternative to LIMIT).\n\n```sql\nSELECT * FROM users ORDER BY id FETCH FIRST 10 ROWS ONLY;\n```",
	"ROWS":       "**ROWS** - Defines window frame in terms of physical rows.\n\n```sql\nSUM(amount) OVER (ORDER BY date ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)\n```",
	"RANGE":      "**RANGE** - Defines window frame in terms of value range.\n\n```sql\nSUM(amount) OVER (ORDER BY date RANGE UNBOUNDED PRECEDING)\n```",
}

// SQL keyword documentation
func getKeywordDocumentation(keyword string) string {
	return keywordDocs[keyword]
}

// sqlKeywords provides completion items for SQL keywords
var sqlKeywords = []CompletionItem{
	{Label: "SELECT", Kind: KeywordCompletion, Detail: "Query data from tables"},
	{Label: "FROM", Kind: KeywordCompletion, Detail: "Specify source table(s)"},
	{Label: "WHERE", Kind: KeywordCompletion, Detail: "Filter rows"},
	{Label: "JOIN", Kind: KeywordCompletion, Detail: "Combine tables"},
	{Label: "LEFT JOIN", Kind: KeywordCompletion, Detail: "Left outer join", InsertText: "LEFT JOIN "},
	{Label: "RIGHT JOIN", Kind: KeywordCompletion, Detail: "Right outer join", InsertText: "RIGHT JOIN "},
	{Label: "INNER JOIN", Kind: KeywordCompletion, Detail: "Inner join", InsertText: "INNER JOIN "},
	{Label: "FULL OUTER JOIN", Kind: KeywordCompletion, Detail: "Full outer join", InsertText: "FULL OUTER JOIN "},
	{Label: "CROSS JOIN", Kind: KeywordCompletion, Detail: "Cross join", InsertText: "CROSS JOIN "},
	{Label: "ON", Kind: KeywordCompletion, Detail: "Join condition"},
	{Label: "AND", Kind: KeywordCompletion, Detail: "Logical AND"},
	{Label: "OR", Kind: KeywordCompletion, Detail: "Logical OR"},
	{Label: "NOT", Kind: KeywordCompletion, Detail: "Logical NOT"},
	{Label: "IN", Kind: KeywordCompletion, Detail: "Value in list"},
	{Label: "BETWEEN", Kind: KeywordCompletion, Detail: "Value in range"},
	{Label: "LIKE", Kind: KeywordCompletion, Detail: "Pattern matching"},
	{Label: "IS NULL", Kind: KeywordCompletion, Detail: "Check for NULL", InsertText: "IS NULL"},
	{Label: "IS NOT NULL", Kind: KeywordCompletion, Detail: "Check for non-NULL", InsertText: "IS NOT NULL"},
	{Label: "GROUP BY", Kind: KeywordCompletion, Detail: "Group rows", InsertText: "GROUP BY "},
	{Label: "ORDER BY", Kind: KeywordCompletion, Detail: "Sort results", InsertText: "ORDER BY "},
	{Label: "HAVING", Kind: KeywordCompletion, Detail: "Filter groups"},
	{Label: "LIMIT", Kind: KeywordCompletion, Detail: "Limit rows returned"},
	{Label: "OFFSET", Kind: KeywordCompletion, Detail: "Skip rows"},
	{Label: "FETCH FIRST", Kind: KeywordCompletion, Detail: "Limit rows (SQL standard)", InsertText: "FETCH FIRST "},
	{Label: "ASC", Kind: KeywordCompletion, Detail: "Ascending order"},
	{Label: "DESC", Kind: KeywordCompletion, Detail: "Descending order"},
	{Label: "NULLS FIRST", Kind: KeywordCompletion, Detail: "NULLs appear first", InsertText: "NULLS FIRST"},
	{Label: "NULLS LAST", Kind: KeywordCompletion, Detail: "NULLs appear last", InsertText: "NULLS LAST"},
	{Label: "DISTINCT", Kind: KeywordCompletion, Detail: "Unique values"},
	{Label: "AS", Kind: KeywordCompletion, Detail: "Create alias"},
	{Label: "CASE", Kind: KeywordCompletion, Detail: "Conditional expression"},
	{Label: "WHEN", Kind: KeywordCompletion, Detail: "CASE condition"},
	{Label: "THEN", Kind: KeywordCompletion, Detail: "CASE result"},
	{Label: "ELSE", Kind: KeywordCompletion, Detail: "CASE default"},
	{Label: "END", Kind: KeywordCompletion, Detail: "End CASE"},
	{Label: "INSERT INTO", Kind: KeywordCompletion, Detail: "Insert rows", InsertText: "INSERT INTO "},
	{Label: "VALUES", Kind: KeywordCompletion, Detail: "Specify values"},
	{Label: "UPDATE", Kind: KeywordCompletion, Detail: "Update rows"},
	{Label: "SET", Kind: KeywordCompletion, Detail: "Set column values"},
	{Label: "DELETE FROM", Kind: KeywordCompletion, Detail: "Delete rows", InsertText: "DELETE FROM "},
	{Label: "CREATE TABLE", Kind: KeywordCompletion, Detail: "Create new table", InsertText: "CREATE TABLE "},
	{Label: "CREATE INDEX", Kind: KeywordCompletion, Detail: "Create index", InsertText: "CREATE INDEX "},
	{Label: "CREATE VIEW", Kind: KeywordCompletion, Detail: "Create view", InsertText: "CREATE VIEW "},
	{Label: "DROP TABLE", Kind: KeywordCompletion, Detail: "Drop table", InsertText: "DROP TABLE "},
	{Label: "DROP INDEX", Kind: KeywordCompletion, Detail: "Drop index", InsertText: "DROP INDEX "},
	{Label: "ALTER TABLE", Kind: KeywordCompletion, Detail: "Alter table", InsertText: "ALTER TABLE "},
	{Label: "TRUNCATE TABLE", Kind: KeywordCompletion, Detail: "Remove all rows", InsertText: "TRUNCATE TABLE "},
	{Label: "WITH", Kind: KeywordCompletion, Detail: "Common Table Expression"},
	{Label: "RECURSIVE", Kind: KeywordCompletion, Detail: "Recursive CTE"},
	{Label: "UNION", Kind: KeywordCompletion, Detail: "Combine results (unique)"},
	{Label: "UNION ALL", Kind: KeywordCompletion, Detail: "Combine results (all)", InsertText: "UNION ALL"},
	{Label: "EXCEPT", Kind: KeywordCompletion, Detail: "Difference of results"},
	{Label: "INTERSECT", Kind: KeywordCompletion, Detail: "Intersection of results"},
	{Label: "COUNT", Kind: FunctionCompletion, Detail: "Count rows", InsertText: "COUNT("},
	{Label: "SUM", Kind: FunctionCompletion, Detail: "Sum values", InsertText: "SUM("},
	{Label: "AVG", Kind: FunctionCompletion, Detail: "Average value", InsertText: "AVG("},
	{Label: "MIN", Kind: FunctionCompletion, Detail: "Minimum value", InsertText: "MIN("},
	{Label: "MAX", Kind: FunctionCompletion, Detail: "Maximum value", InsertText: "MAX("},
	{Label: "ROW_NUMBER", Kind: FunctionCompletion, Detail: "Row number", InsertText: "ROW_NUMBER() OVER ("},
	{Label: "RANK", Kind: FunctionCompletion, Detail: "Rank with gaps", InsertText: "RANK() OVER ("},
	{Label: "DENSE_RANK", Kind: FunctionCompletion, Detail: "Rank without gaps", InsertText: "DENSE_RANK() OVER ("},
	{Label: "NTILE", Kind: FunctionCompletion, Detail: "Divide into buckets", InsertText: "NTILE("},
	{Label: "LAG", Kind: FunctionCompletion, Detail: "Previous row value", InsertText: "LAG("},
	{Label: "LEAD", Kind: FunctionCompletion, Detail: "Next row value", InsertText: "LEAD("},
	{Label: "FIRST_VALUE", Kind: FunctionCompletion, Detail: "First value in window", InsertText: "FIRST_VALUE("},
	{Label: "LAST_VALUE", Kind: FunctionCompletion, Detail: "Last value in window", InsertText: "LAST_VALUE("},
	{Label: "OVER", Kind: KeywordCompletion, Detail: "Window specification"},
	{Label: "PARTITION BY", Kind: KeywordCompletion, Detail: "Partition window", InsertText: "PARTITION BY "},
	{Label: "ROWS BETWEEN", Kind: KeywordCompletion, Detail: "Window frame (rows)", InsertText: "ROWS BETWEEN "},
	{Label: "RANGE BETWEEN", Kind: KeywordCompletion, Detail: "Window frame (range)", InsertText: "RANGE BETWEEN "},
	{Label: "UNBOUNDED PRECEDING", Kind: KeywordCompletion, Detail: "Frame start", InsertText: "UNBOUNDED PRECEDING"},
	{Label: "CURRENT ROW", Kind: KeywordCompletion, Detail: "Current row", InsertText: "CURRENT ROW"},
	{Label: "UNBOUNDED FOLLOWING", Kind: KeywordCompletion, Detail: "Frame end", InsertText: "UNBOUNDED FOLLOWING"},
	{Label: "MERGE INTO", Kind: KeywordCompletion, Detail: "Merge statement", InsertText: "MERGE INTO "},
	{Label: "USING", Kind: KeywordCompletion, Detail: "Merge source"},
	{Label: "WHEN MATCHED", Kind: KeywordCompletion, Detail: "Merge match condition", InsertText: "WHEN MATCHED THEN"},
	{Label: "WHEN NOT MATCHED", Kind: KeywordCompletion, Detail: "Merge no-match condition", InsertText: "WHEN NOT MATCHED THEN"},
	{Label: "ROLLUP", Kind: KeywordCompletion, Detail: "Hierarchical grouping"},
	{Label: "CUBE", Kind: KeywordCompletion, Detail: "All grouping combinations"},
	{Label: "GROUPING SETS", Kind: KeywordCompletion, Detail: "Multiple groupings", InsertText: "GROUPING SETS ("},
	{Label: "TRUE", Kind: KeywordCompletion, Detail: "Boolean true"},
	{Label: "FALSE", Kind: KeywordCompletion, Detail: "Boolean false"},
	{Label: "NULL", Kind: KeywordCompletion, Detail: "NULL value"},
	{Label: "DEFAULT", Kind: KeywordCompletion, Detail: "Default value"},
	{Label: "PRIMARY KEY", Kind: KeywordCompletion, Detail: "Primary key constraint", InsertText: "PRIMARY KEY"},
	{Label: "FOREIGN KEY", Kind: KeywordCompletion, Detail: "Foreign key constraint", InsertText: "FOREIGN KEY"},
	{Label: "REFERENCES", Kind: KeywordCompletion, Detail: "Foreign key reference"},
	{Label: "UNIQUE", Kind: KeywordCompletion, Detail: "Unique constraint"},
	{Label: "NOT NULL", Kind: KeywordCompletion, Detail: "Not null constraint", InsertText: "NOT NULL"},
	{Label: "CHECK", Kind: KeywordCompletion, Detail: "Check constraint"},
	{Label: "CONSTRAINT", Kind: KeywordCompletion, Detail: "Named constraint"},
	{Label: "INDEX", Kind: KeywordCompletion, Detail: "Index"},
	{Label: "CASCADE", Kind: KeywordCompletion, Detail: "Cascade action"},
	{Label: "RESTRICT", Kind: KeywordCompletion, Detail: "Restrict action"},
	{Label: "COALESCE", Kind: FunctionCompletion, Detail: "First non-null value", InsertText: "COALESCE("},
	{Label: "NULLIF", Kind: FunctionCompletion, Detail: "Return null if equal", InsertText: "NULLIF("},
	{Label: "CAST", Kind: FunctionCompletion, Detail: "Type conversion", InsertText: "CAST("},
	{Label: "CONVERT", Kind: FunctionCompletion, Detail: "Type conversion", InsertText: "CONVERT("},
	{Label: "SUBSTRING", Kind: FunctionCompletion, Detail: "Extract substring", InsertText: "SUBSTRING("},
	{Label: "TRIM", Kind: FunctionCompletion, Detail: "Remove whitespace", InsertText: "TRIM("},
	{Label: "UPPER", Kind: FunctionCompletion, Detail: "Convert to uppercase", InsertText: "UPPER("},
	{Label: "LOWER", Kind: FunctionCompletion, Detail: "Convert to lowercase", InsertText: "LOWER("},
	{Label: "LENGTH", Kind: FunctionCompletion, Detail: "String length", InsertText: "LENGTH("},
	{Label: "CONCAT", Kind: FunctionCompletion, Detail: "Concatenate strings", InsertText: "CONCAT("},
	{Label: "NOW", Kind: FunctionCompletion, Detail: "Current timestamp", InsertText: "NOW()"},
	{Label: "CURRENT_DATE", Kind: FunctionCompletion, Detail: "Current date", InsertText: "CURRENT_DATE"},
	{Label: "CURRENT_TIME", Kind: FunctionCompletion, Detail: "Current time", InsertText: "CURRENT_TIME"},
	{Label: "CURRENT_TIMESTAMP", Kind: FunctionCompletion, Detail: "Current timestamp", InsertText: "CURRENT_TIMESTAMP"},
}

// sqlSnippets provides snippet completions for common SQL patterns
var sqlSnippets = []CompletionItem{
	{
		Label:            "sel",
		Kind:             SnippetCompletion,
		Detail:           "SELECT statement",
		InsertText:       "SELECT ${1:columns}\nFROM ${2:table}\nWHERE ${3:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "selall",
		Kind:             SnippetCompletion,
		Detail:           "SELECT * FROM table",
		InsertText:       "SELECT *\nFROM ${1:table}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "selcount",
		Kind:             SnippetCompletion,
		Detail:           "SELECT COUNT(*)",
		InsertText:       "SELECT COUNT(*)\nFROM ${1:table}\nWHERE ${2:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "seljoin",
		Kind:             SnippetCompletion,
		Detail:           "SELECT with JOIN",
		InsertText:       "SELECT ${1:columns}\nFROM ${2:table1} t1\nJOIN ${3:table2} t2 ON t1.${4:id} = t2.${5:foreign_id}\nWHERE ${6:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "selleft",
		Kind:             SnippetCompletion,
		Detail:           "SELECT with LEFT JOIN",
		InsertText:       "SELECT ${1:columns}\nFROM ${2:table1} t1\nLEFT JOIN ${3:table2} t2 ON t1.${4:id} = t2.${5:foreign_id}\nWHERE ${6:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "selgroup",
		Kind:             SnippetCompletion,
		Detail:           "SELECT with GROUP BY",
		InsertText:       "SELECT ${1:column}, COUNT(*) as count\nFROM ${2:table}\nGROUP BY ${1:column}\nHAVING COUNT(*) > ${3:1}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "ins",
		Kind:             SnippetCompletion,
		Detail:           "INSERT statement",
		InsertText:       "INSERT INTO ${1:table} (${2:columns})\nVALUES (${3:values})",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "inssel",
		Kind:             SnippetCompletion,
		Detail:           "INSERT SELECT statement",
		InsertText:       "INSERT INTO ${1:target_table} (${2:columns})\nSELECT ${2:columns}\nFROM ${3:source_table}\nWHERE ${4:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "upd",
		Kind:             SnippetCompletion,
		Detail:           "UPDATE statement",
		InsertText:       "UPDATE ${1:table}\nSET ${2:column} = ${3:value}\nWHERE ${4:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "del",
		Kind:             SnippetCompletion,
		Detail:           "DELETE statement",
		InsertText:       "DELETE FROM ${1:table}\nWHERE ${2:condition}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "cretbl",
		Kind:             SnippetCompletion,
		Detail:           "CREATE TABLE statement",
		InsertText:       "CREATE TABLE ${1:table_name} (\n\t${2:id} INT PRIMARY KEY,\n\t${3:column} ${4:VARCHAR(255)}\n)",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "creidx",
		Kind:             SnippetCompletion,
		Detail:           "CREATE INDEX statement",
		InsertText:       "CREATE INDEX ${1:idx_name} ON ${2:table} (${3:column})",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "cte",
		Kind:             SnippetCompletion,
		Detail:           "Common Table Expression (WITH)",
		InsertText:       "WITH ${1:cte_name} AS (\n\tSELECT ${2:columns}\n\tFROM ${3:table}\n\tWHERE ${4:condition}\n)\nSELECT *\nFROM ${1:cte_name}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "cterec",
		Kind:             SnippetCompletion,
		Detail:           "Recursive CTE",
		InsertText:       "WITH RECURSIVE ${1:cte_name} AS (\n\t-- Base case\n\tSELECT ${2:columns}\n\tFROM ${3:table}\n\tWHERE ${4:base_condition}\n\t\n\tUNION ALL\n\t\n\t-- Recursive case\n\tSELECT ${2:columns}\n\tFROM ${3:table} t\n\tJOIN ${1:cte_name} c ON t.${5:parent_id} = c.${6:id}\n)\nSELECT * FROM ${1:cte_name}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "case",
		Kind:             SnippetCompletion,
		Detail:           "CASE expression",
		InsertText:       "CASE\n\tWHEN ${1:condition} THEN ${2:result}\n\tELSE ${3:default}\nEND",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "casecol",
		Kind:             SnippetCompletion,
		Detail:           "CASE on column value",
		InsertText:       "CASE ${1:column}\n\tWHEN ${2:value1} THEN ${3:result1}\n\tWHEN ${4:value2} THEN ${5:result2}\n\tELSE ${6:default}\nEND",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "window",
		Kind:             SnippetCompletion,
		Detail:           "Window function",
		InsertText:       "${1:ROW_NUMBER}() OVER (\n\tPARTITION BY ${2:partition_column}\n\tORDER BY ${3:order_column}\n)",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "merge",
		Kind:             SnippetCompletion,
		Detail:           "MERGE statement",
		InsertText:       "MERGE INTO ${1:target_table} t\nUSING ${2:source_table} s ON t.${3:id} = s.${3:id}\nWHEN MATCHED THEN\n\tUPDATE SET t.${4:column} = s.${4:column}\nWHEN NOT MATCHED THEN\n\tINSERT (${5:columns}) VALUES (${6:values})",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "trunc",
		Kind:             SnippetCompletion,
		Detail:           "TRUNCATE TABLE",
		InsertText:       "TRUNCATE TABLE ${1:table_name}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "altertbl",
		Kind:             SnippetCompletion,
		Detail:           "ALTER TABLE ADD COLUMN",
		InsertText:       "ALTER TABLE ${1:table_name}\nADD COLUMN ${2:column_name} ${3:data_type}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "droptbl",
		Kind:             SnippetCompletion,
		Detail:           "DROP TABLE IF EXISTS",
		InsertText:       "DROP TABLE IF EXISTS ${1:table_name}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "union",
		Kind:             SnippetCompletion,
		Detail:           "UNION query",
		InsertText:       "SELECT ${1:columns} FROM ${2:table1}\nUNION\nSELECT ${1:columns} FROM ${3:table2}",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "exists",
		Kind:             SnippetCompletion,
		Detail:           "EXISTS subquery",
		InsertText:       "EXISTS (\n\tSELECT 1\n\tFROM ${1:table}\n\tWHERE ${2:condition}\n)",
		InsertTextFormat: SnippetFormat,
	},
	{
		Label:            "subq",
		Kind:             SnippetCompletion,
		Detail:           "Subquery",
		InsertText:       "(\n\tSELECT ${1:column}\n\tFROM ${2:table}\n\tWHERE ${3:condition}\n)",
		InsertTextFormat: SnippetFormat,
	},
}

// handleDocumentSymbol returns symbols in the document (SQL statements, tables, columns)
func (h *Handler) handleDocumentSymbol(params json.RawMessage) ([]DocumentSymbol, error) {
	var p DocumentSymbolParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	doc, ok := h.server.Documents().Get(p.TextDocument.URI)
	if !ok {
		return []DocumentSymbol{}, nil
	}
	content := doc.Content
	// doc.Lines is strings.Split(content, "\n"); it is shared and read-only.
	lines := doc.Lines

	// Parse the SQL to extract symbols
	parsed, err := parseForDialect(content, h.currentDialect())
	if err != nil {
		// Return empty symbols on parse error
		return []DocumentSymbol{}, nil
	}

	symbols := []DocumentSymbol{}

	validSpans := len(parsed.StatementStarts) == len(parsed.Statements) && len(parsed.StatementEnds) == len(parsed.Statements)
	for i, stmt := range parsed.Statements {
		if _, ok := stmt.(*ast.BatchSeparator); ok {
			continue
		}
		var span Range
		if validSpans {
			span = statementRange(parsed.StatementStarts[i], parsed.StatementEnds[i], lines, h.utf8Pos())
		}
		symbols = append(symbols, *h.extractStatementSymbol(stmt, i, lines, span))
	}

	return symbols, nil
}

// locationToPosition converts a parser byte location to a clamped LSP position.
func locationToPosition(loc models.Location, lines []string, utf8Pos bool) Position {
	line, char := loc.Line-1, loc.Column-1
	if line < 0 {
		line = 0
	}
	if char < 0 {
		char = 0
	}
	if line < len(lines) {
		// Parser columns are byte offsets; LSP characters are UTF-16 units.
		char = byteToCol(lines[line], char, utf8Pos)
	}
	return Position{Line: line, Character: char}
}

// statementRange converts one pair of parser spans without scanning source text.
func statementRange(start, end models.Location, lines []string, utf8Pos bool) Range {
	return Range{Start: locationToPosition(start, lines, utf8Pos), End: locationToPosition(end, lines, utf8Pos)}
}

func (h *Handler) extractStatementSymbol(stmt ast.Statement, index int, lines []string, span Range) *DocumentSymbol {
	name, detail, kind := statementSymbolInfo(stmt, index)
	selectionEnd := span.Start
	u8 := h.utf8Pos()
	selectionEnd.Character += colLen(name, u8)
	if selectionEnd.Line < len(lines) && selectionEnd.Character > colLen(lines[selectionEnd.Line], u8) {
		selectionEnd.Character = colLen(lines[selectionEnd.Line], u8)
	}
	if span.End.Line < selectionEnd.Line || (span.End.Line == selectionEnd.Line && span.End.Character < selectionEnd.Character) {
		selectionEnd = span.End
	}
	return &DocumentSymbol{Name: name, Detail: detail, Kind: kind, Range: span,
		SelectionRange: Range{Start: span.Start, End: selectionEnd}}
}

// statementSymbolInfo maps a concrete Statement to its LSP symbol metadata
// using a proper two-value type switch. This replaces the prior
// fmt.Sprintf("%T", stmt) + strings.Contains dispatch.
func statementSymbolInfo(stmt ast.Statement, index int) (name, detail string, kind SymbolKind) {
	n := index + 1
	switch s := stmt.(type) {
	case *ast.SelectStatement:
		detail = "SELECT statement"
		if t := selectPrimaryTable(s); t != "" {
			name = fmt.Sprintf("SELECT from %s", t)
		} else {
			name = fmt.Sprintf("SELECT #%d", n)
		}
		kind = SymbolMethod
	case *ast.InsertStatement:
		detail = "INSERT statement"
		if s.TableName != "" {
			name = fmt.Sprintf("INSERT into %s", s.TableName)
		} else {
			name = fmt.Sprintf("INSERT #%d", n)
		}
		kind = SymbolMethod
	case *ast.UpdateStatement:
		detail = "UPDATE statement"
		if s.TableName != "" {
			name = fmt.Sprintf("UPDATE %s", s.TableName)
		} else {
			name = fmt.Sprintf("UPDATE #%d", n)
		}
		kind = SymbolMethod
	case *ast.DeleteStatement:
		detail = "DELETE statement"
		if s.TableName != "" {
			name = fmt.Sprintf("DELETE from %s", s.TableName)
		} else {
			name = fmt.Sprintf("DELETE #%d", n)
		}
		kind = SymbolMethod
	case *ast.MergeStatement:
		detail = "DML statement"
		if s.TargetTable.Name != "" {
			name = fmt.Sprintf("MERGE into %s", s.TargetTable.Name)
		} else {
			name = fmt.Sprintf("MERGE #%d", n)
		}
		kind = SymbolMethod
	case *ast.CreateTableStatement:
		detail = "DDL statement"
		if s.Name != "" {
			name = fmt.Sprintf("CREATE TABLE %s", s.Name)
		} else {
			name = fmt.Sprintf("CREATE TABLE #%d", n)
		}
		kind = SymbolStruct
	case *ast.CreateViewStatement:
		detail = "DDL statement"
		if s.Name != "" {
			name = fmt.Sprintf("CREATE VIEW %s", s.Name)
		} else {
			name = fmt.Sprintf("CREATE VIEW #%d", n)
		}
		kind = SymbolStruct
	case *ast.CreateIndexStatement:
		detail = "DDL statement"
		if s.Name != "" {
			name = fmt.Sprintf("CREATE INDEX %s", s.Name)
		} else {
			name = fmt.Sprintf("CREATE INDEX #%d", n)
		}
		kind = SymbolStruct
	case *ast.CreateMaterializedViewStatement:
		detail = "DDL statement"
		if s.Name != "" {
			name = fmt.Sprintf("CREATE MATERIALIZED VIEW %s", s.Name)
		} else {
			name = fmt.Sprintf("CREATE MATERIALIZED VIEW #%d", n)
		}
		kind = SymbolStruct
	case *ast.CreateSequenceStatement:
		detail = "DDL statement"
		if s.Name != nil && s.Name.Name != "" {
			name = fmt.Sprintf("CREATE SEQUENCE %s", s.Name.Name)
		} else {
			name = fmt.Sprintf("CREATE SEQUENCE #%d", n)
		}
		kind = SymbolStruct
	case *ast.DropStatement:
		detail = "DDL statement"
		obj := s.ObjectType
		if obj == "" {
			obj = "object"
		}
		if len(s.Names) > 0 {
			name = fmt.Sprintf("DROP %s %s", obj, s.Names[0])
		} else {
			name = fmt.Sprintf("DROP %s #%d", obj, n)
		}
		kind = SymbolStruct
	case *ast.DropSequenceStatement:
		detail = "DDL statement"
		if s.Name != nil && s.Name.Name != "" {
			name = fmt.Sprintf("DROP SEQUENCE %s", s.Name.Name)
		} else {
			name = fmt.Sprintf("DROP SEQUENCE #%d", n)
		}
		kind = SymbolStruct
	case *ast.AlterStatement:
		detail = "DDL statement"
		if s.Name != "" {
			name = fmt.Sprintf("ALTER %s", s.Name)
		} else {
			name = fmt.Sprintf("ALTER #%d", n)
		}
		kind = SymbolStruct
	case *ast.AlterTableStatement:
		detail = "DDL statement"
		if s.Table != "" {
			name = fmt.Sprintf("ALTER TABLE %s", s.Table)
		} else {
			name = fmt.Sprintf("ALTER TABLE #%d", n)
		}
		kind = SymbolStruct
	case *ast.AlterSequenceStatement:
		detail = "DDL statement"
		if s.Name != nil && s.Name.Name != "" {
			name = fmt.Sprintf("ALTER SEQUENCE %s", s.Name.Name)
		} else {
			name = fmt.Sprintf("ALTER SEQUENCE #%d", n)
		}
		kind = SymbolStruct
	case *ast.TruncateStatement:
		detail = "DDL statement"
		if len(s.Tables) > 0 {
			name = fmt.Sprintf("TRUNCATE %s", s.Tables[0])
		} else {
			name = fmt.Sprintf("TRUNCATE #%d", n)
		}
		kind = SymbolStruct
	case *ast.WithClause:
		detail = "WITH (CTE) statement"
		name = fmt.Sprintf("WITH #%d", n)
		kind = SymbolMethod
	default:
		// Show the statement kind (BEGIN, BEGIN TRY, IF, ...), never a Go
		// type name.
		detail = ast.StatementKind(stmt)
		if detail == "" {
			detail = "Statement"
		}
		name = fmt.Sprintf("Statement #%d", n)
		kind = SymbolVariable
	}
	return name, detail, kind
}

// selectPrimaryTable returns the first FROM table of a SELECT statement, if
// present, for use in the outline label. Empty string if no identifiable
// table (e.g., SELECT with only subqueries).
func selectPrimaryTable(s *ast.SelectStatement) string {
	if s == nil || len(s.From) == 0 {
		return ""
	}
	return s.From[0].Name
}

// handleSignatureHelp provides signature help for SQL functions.
//
// This handler displays function parameter information when the user types
// an opening parenthesis or comma. It helps users understand function
// signatures without leaving their editor.
//
// Supported Functions (20+):
//   - Aggregates: COUNT, SUM, AVG, MIN, MAX
//   - Window: ROW_NUMBER, RANK, DENSE_RANK, NTILE, LAG, LEAD, FIRST_VALUE, LAST_VALUE
//   - String: SUBSTRING, TRIM, UPPER, LOWER, LENGTH, CONCAT
//   - Type: CAST, COALESCE, NULLIF
//
// Trigger Characters:
//   - '(': Show signature when function call begins
//   - ',': Update active parameter when typing arguments
//
// The response includes:
//   - Function signature with parameter names
//   - Documentation for the function
//   - Documentation for each parameter
//   - Active parameter highlighting
//
// Returns:
//   - SignatureHelp with function signature and active parameter
//   - Empty SignatureHelp if cursor not in function call
//   - Error if document not found or params invalid
func (h *Handler) handleSignatureHelp(params json.RawMessage) (*SignatureHelp, error) {
	var p TextDocumentPositionParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	doc, ok := h.server.Documents().Get(p.TextDocument.URI)
	if !ok {
		return &SignatureHelp{}, nil
	}

	// Get the function name at position (doc.Lines is shared and read-only)
	funcName, paramIndex := functionAtPosition(doc.Lines, p.Position, doc.utf8Pos)
	if funcName == "" {
		return &SignatureHelp{}, nil
	}

	// Look up function signature
	sig := getSQLFunctionSignature(strings.ToUpper(funcName))
	if sig == nil {
		return &SignatureHelp{}, nil
	}

	return &SignatureHelp{
		Signatures:      []SignatureInformation{*sig},
		ActiveSignature: 0,
		ActiveParameter: paramIndex,
	}, nil
}

// functionAtPosition finds the function name and parameter index at a position.
// lines is the document split on "\n" (Document.Lines) and is not modified.
func functionAtPosition(lines []string, pos Position, utf8Pos bool) (string, int) {
	if pos.Line < 0 || pos.Character < 0 || pos.Line >= len(lines) {
		return "", 0
	}

	line := lines[pos.Line]
	if pos.Character > colLen(line, utf8Pos) {
		return "", 0
	}
	pos.Character = colToByte(line, pos.Character, utf8Pos)

	// Look backwards for opening parenthesis to find function name
	parenCount := 0
	paramIndex := 0
	funcEnd := -1

	for i := pos.Character - 1; i >= 0; i-- {
		ch := line[i]
		if ch == ')' {
			parenCount++
		} else if ch == '(' {
			if parenCount == 0 {
				funcEnd = i
				break
			}
			parenCount--
		} else if ch == ',' && parenCount == 0 {
			paramIndex++
		}
	}

	if funcEnd < 0 {
		return "", 0
	}

	// Extract function name (word before the parenthesis)
	funcStart := funcEnd - 1
	for funcStart >= 0 && (isAlphanumeric(line[funcStart]) || line[funcStart] == '_') {
		funcStart--
	}
	funcStart++

	if funcStart >= funcEnd {
		return "", 0
	}

	return line[funcStart:funcEnd], paramIndex
}

// isAlphanumeric checks if a byte is alphanumeric
func isAlphanumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// sqlFunctionSignatures maps upper-case SQL function names to their signature
// help. It is built once at package init and is read-only afterwards; never
// mutate it or the values it points to.
var sqlFunctionSignatures = map[string]*SignatureInformation{
	"COUNT": {
		Label:         "COUNT(expression)",
		Documentation: "Returns the number of rows that match a specified condition.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to count. Use * for all rows."},
		},
	},
	"SUM": {
		Label:         "SUM(expression)",
		Documentation: "Returns the sum of all values in the expression.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Numeric column or expression to sum."},
		},
	},
	"AVG": {
		Label:         "AVG(expression)",
		Documentation: "Returns the average value of the expression.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Numeric column or expression to average."},
		},
	},
	"MIN": {
		Label:         "MIN(expression)",
		Documentation: "Returns the minimum value in the expression.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to find minimum value."},
		},
	},
	"MAX": {
		Label:         "MAX(expression)",
		Documentation: "Returns the maximum value in the expression.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to find maximum value."},
		},
	},
	"COALESCE": {
		Label:         "COALESCE(value1, value2, ...)",
		Documentation: "Returns the first non-null value in the list.",
		Parameters: []ParameterInformation{
			{Label: "value1", Documentation: "First value to check."},
			{Label: "value2, ...", Documentation: "Additional values to check."},
		},
	},
	"NULLIF": {
		Label:         "NULLIF(expression1, expression2)",
		Documentation: "Returns NULL if expression1 equals expression2, otherwise returns expression1.",
		Parameters: []ParameterInformation{
			{Label: "expression1", Documentation: "Value to return if not equal."},
			{Label: "expression2", Documentation: "Value to compare against."},
		},
	},
	"CAST": {
		Label:         "CAST(expression AS type)",
		Documentation: "Converts an expression to a specified data type.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Value to convert."},
			{Label: "type", Documentation: "Target data type."},
		},
	},
	"SUBSTRING": {
		Label:         "SUBSTRING(string, start, length)",
		Documentation: "Extracts a substring from a string.",
		Parameters: []ParameterInformation{
			{Label: "string", Documentation: "Source string."},
			{Label: "start", Documentation: "Starting position (1-based)."},
			{Label: "length", Documentation: "Number of characters to extract."},
		},
	},
	"TRIM": {
		Label:         "TRIM([LEADING|TRAILING|BOTH] [characters] FROM string)",
		Documentation: "Removes leading/trailing characters from a string.",
		Parameters: []ParameterInformation{
			{Label: "string", Documentation: "String to trim."},
		},
	},
	"UPPER": {
		Label:         "UPPER(string)",
		Documentation: "Converts a string to uppercase.",
		Parameters: []ParameterInformation{
			{Label: "string", Documentation: "String to convert."},
		},
	},
	"LOWER": {
		Label:         "LOWER(string)",
		Documentation: "Converts a string to lowercase.",
		Parameters: []ParameterInformation{
			{Label: "string", Documentation: "String to convert."},
		},
	},
	"LENGTH": {
		Label:         "LENGTH(string)",
		Documentation: "Returns the length of a string.",
		Parameters: []ParameterInformation{
			{Label: "string", Documentation: "String to measure."},
		},
	},
	"CONCAT": {
		Label:         "CONCAT(string1, string2, ...)",
		Documentation: "Concatenates two or more strings.",
		Parameters: []ParameterInformation{
			{Label: "string1", Documentation: "First string."},
			{Label: "string2, ...", Documentation: "Additional strings to concatenate."},
		},
	},
	"ROW_NUMBER": {
		Label:         "ROW_NUMBER() OVER (ORDER BY column)",
		Documentation: "Assigns unique sequential integers to rows within a partition.",
		Parameters:    []ParameterInformation{},
	},
	"RANK": {
		Label:         "RANK() OVER (ORDER BY column)",
		Documentation: "Assigns a rank to each row with gaps for ties.",
		Parameters:    []ParameterInformation{},
	},
	"DENSE_RANK": {
		Label:         "DENSE_RANK() OVER (ORDER BY column)",
		Documentation: "Assigns a rank to each row without gaps for ties.",
		Parameters:    []ParameterInformation{},
	},
	"LAG": {
		Label:         "LAG(expression, offset, default) OVER (...)",
		Documentation: "Accesses data from a previous row in the same result set.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to return."},
			{Label: "offset", Documentation: "Number of rows back (default 1)."},
			{Label: "default", Documentation: "Value to return if offset goes beyond partition."},
		},
	},
	"LEAD": {
		Label:         "LEAD(expression, offset, default) OVER (...)",
		Documentation: "Accesses data from a following row in the same result set.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to return."},
			{Label: "offset", Documentation: "Number of rows forward (default 1)."},
			{Label: "default", Documentation: "Value to return if offset goes beyond partition."},
		},
	},
	"FIRST_VALUE": {
		Label:         "FIRST_VALUE(expression) OVER (...)",
		Documentation: "Returns the first value in an ordered set of values.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to return."},
		},
	},
	"LAST_VALUE": {
		Label:         "LAST_VALUE(expression) OVER (...)",
		Documentation: "Returns the last value in an ordered set of values.",
		Parameters: []ParameterInformation{
			{Label: "expression", Documentation: "Column or expression to return."},
		},
	},
	"NTILE": {
		Label:         "NTILE(num_buckets) OVER (...)",
		Documentation: "Divides rows into a specified number of groups.",
		Parameters: []ParameterInformation{
			{Label: "num_buckets", Documentation: "Number of groups to create."},
		},
	},
}

// getSQLFunctionSignature returns the signature for a SQL function.
// The result is shared: callers must not mutate the pointee or its Parameters slice.
func getSQLFunctionSignature(funcName string) *SignatureInformation {
	return sqlFunctionSignatures[funcName]
}

// handleCodeAction provides code actions (quick fixes) for diagnostics.
//
// This handler suggests automatic fixes for common SQL syntax errors and
// style issues. Code actions appear in the editor as lightbulb suggestions
// that users can apply with a single click.
//
// Supported Quick Fixes:
//   - Add missing semicolon at end of statement
//   - Convert keywords to uppercase for style consistency
//   - Fix common syntax errors with automatic corrections
//
// Code Action Workflow:
//  1. Editor sends diagnostics that need fixes
//  2. Handler analyzes error messages
//  3. Generates appropriate TextEdit operations
//  4. Returns CodeAction with title and edit
//  5. User accepts/rejects fix in editor
//
// Each CodeAction includes:
//   - Title: Human-readable description of the fix
//   - Kind: Type of action (quickfix, refactor, etc.)
//   - Diagnostics: Which diagnostics this action resolves
//   - Edit: WorkspaceEdit with precise text changes
//
// Returns:
//   - Array of CodeAction suggestions for the given diagnostics
//   - Empty array if no fixes available
//   - Error if params invalid
func (h *Handler) handleCodeAction(params json.RawMessage) ([]CodeAction, error) {
	var p CodeActionParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}

	actions := []CodeAction{}

	// Generate quick fixes based on diagnostics
	for _, diag := range p.Context.Diagnostics {
		codeActions := h.getCodeActionsForDiagnostic(p.TextDocument.URI, diag)
		actions = append(actions, codeActions...)
	}

	return actions, nil
}

// getCodeActionsForDiagnostic generates code actions for a specific diagnostic
func (h *Handler) getCodeActionsForDiagnostic(uri string, diag Diagnostic) []CodeAction {
	actions := []CodeAction{}
	// Lint locations mark a point, not a safe replacement range.
	if code, ok := diag.Code.(string); ok && strings.HasPrefix(code, "L0") {
		return actions
	}
	msg := strings.ToLower(diag.Message)

	// Common SQL error fixes
	if strings.Contains(msg, "unexpected") || strings.Contains(msg, "expected") {
		// Suggest adding missing semicolon
		if strings.Contains(msg, "semicolon") || strings.Contains(msg, ";") {
			actions = append(actions, CodeAction{
				Title:       "Add missing semicolon",
				Kind:        CodeActionQuickFix,
				Diagnostics: []Diagnostic{diag},
				Edit: &WorkspaceEdit{
					Changes: map[string][]TextEdit{
						uri: {
							{
								Range:   Range{Start: diag.Range.End, End: diag.Range.End},
								NewText: ";",
							},
						},
					},
				},
			})
		}
	}

	// Suggest uppercase for keywords
	if strings.Contains(msg, "keyword") {
		doc, ok := h.server.Documents().Get(uri)
		if ok {
			lines := doc.Lines
			if diag.Range.Start.Line < len(lines) {
				line := lines[diag.Range.Start.Line]
				start := colToByte(line, diag.Range.Start.Character, doc.utf8Pos)
				end := colToByte(line, diag.Range.End.Character, doc.utf8Pos)
				if start < len(line) && end <= len(line) && start < end {
					word := line[start:end]
					upper := strings.ToUpper(word)
					if word != upper {
						actions = append(actions, CodeAction{
							Title:       fmt.Sprintf("Convert '%s' to uppercase", word),
							Kind:        CodeActionQuickFix,
							Diagnostics: []Diagnostic{diag},
							Edit: &WorkspaceEdit{
								Changes: map[string][]TextEdit{
									uri: {
										{
											Range:   diag.Range,
											NewText: upper,
										},
									},
								},
							},
						})
					}
				}
			}
		}
	}

	return actions
}

// truncateForLog truncates raw JSON for logging purposes to avoid overly verbose logs
func truncateForLog(data json.RawMessage) string {
	const maxLen = 200
	s := string(data)
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

// handleSemanticTokensFull handles textDocument/semanticTokens/full requests.
// It classifies the document with pkg/highlight and returns LSP-encoded
// semantic token data. Invalid SQL is still highlighted up to the first
// lexical error; unknown documents yield an empty token stream.
func (h *Handler) handleSemanticTokensFull(params SemanticTokensParams) (*SemanticTokens, error) {
	content, ok := h.server.Documents().GetContent(params.TextDocument.URI)
	if !ok {
		return &SemanticTokens{Data: []uint32{}}, nil
	}
	spans := highlight.Spans(content, highlight.WithDialect(h.currentDialect()))
	return &SemanticTokens{Data: encodeSemanticTokens(content, spans, h.utf8Pos())}, nil
}

// utf8Pos reports whether the client negotiated positionEncoding "utf-8".
func (h *Handler) utf8Pos() bool { return h.server.Documents().utf8Pos.Load() }

// negotiatePositionEncoding picks the position encoding from the client's
// general.positionEncodings (LSP 3.17): utf-8 when offered, otherwise the
// mandatory UTF-16 default.
func (h *Handler) negotiatePositionEncoding(offered []string) PositionEncodingKind {
	for _, e := range offered {
		if e == string(PositionEncodingUTF8) {
			h.server.Documents().utf8Pos.Store(true)
			return PositionEncodingUTF8
		}
	}
	h.server.Documents().utf8Pos.Store(false)
	return ""
}

// dialectFromInitOptions extracts the "dialect" entry from the client's
// initializationOptions (as sent by the VS Code extension). A missing or
// non-string value yields DialectGeneric. The name is resolved by
// keywords.ResolveDialect (case-insensitive, aliases such as mssql or pg); an
// unrecognised name yields DialectGeneric together with a non-nil
// *keywords.UnknownDialectError so the caller can warn the user.
func dialectFromInitOptions(opts any) (keywords.SQLDialect, error) {
	m, ok := opts.(map[string]any)
	if !ok {
		return keywords.DialectGeneric, nil
	}
	name, ok := m["dialect"].(string)
	if !ok {
		return keywords.DialectGeneric, nil
	}
	d, err := keywords.ResolveDialect(name)
	if err != nil {
		return keywords.DialectGeneric, err
	}
	if d == "" {
		return keywords.DialectGeneric, nil
	}
	return d, nil
}

// warnUnknownDialect tells the user that a configured dialect name was not
// recognised and that the generic dialect is used instead.
func (h *Handler) warnUnknownDialect(err error) {
	if err == nil {
		return
	}
	h.server.Logger().Printf("%v; falling back to generic", err)
	h.server.SendNotification("window/showMessage", ShowMessageParams{
		Type:    MessageWarning,
		Message: fmt.Sprintf("%v. Using the generic dialect.", err),
	})
}

// initDialectName returns the "dialect" entry of initializationOptions as
// configured (any JSON value, formatted), or "" when it is absent.
func initDialectName(opts any) string {
	m, ok := opts.(map[string]any)
	if !ok {
		return ""
	}
	v, present := m["dialect"]
	if !present {
		return ""
	}
	return fmt.Sprint(v)
}

// dialectSettingName returns the gosqlx.dialect entry of
// workspace/didChangeConfiguration settings as configured, or "".
func dialectSettingName(settings any) string {
	root, ok := settings.(map[string]any)
	if !ok {
		return ""
	}
	return initDialectName(root["gosqlx"])
}

// noteDialectSetting records name as the configured dialect value and
// reports whether it differs from the value recorded before. Warnings about
// an unknown dialect are shown only when the configured value changes.
func (h *Handler) noteDialectSetting(name string) bool {
	prev := h.dialectSetting.Swap(&name)
	return prev == nil || *prev != name
}

// setDialect records the SQL dialect used by all language features and
// reports whether it differs from the previous one.
func (h *Handler) setDialect(d keywords.SQLDialect) bool {
	changed, _ := h.configure(d, nil)
	h.server.Logger().Printf("SQL dialect: %s", d)
	return changed
}

// currentDialect returns the SQL dialect used by all language features.
func (h *Handler) currentDialect() keywords.SQLDialect {
	return h.diagnosticSettings().dialect
}

// semanticTokenSpec describes how a highlight.Category is reported to LSP
// clients: a token type name and its modifier names.
type semanticTokenSpec struct {
	tokenType string
	modifiers []string
}

// semanticTokenSpecs is the single source of truth for semantic tokens. The
// advertised legend and the per-category encoding are both derived from it,
// so they cannot drift apart. Only standard LSP token types and modifiers are
// used, so editor themes color them without extension-specific configuration.
//
// Categories absent from this table are omitted from the token stream:
// Punctuation has no standard token type, and Error is already reported
// through diagnostics.
var semanticTokenSpecs = map[highlight.Category]semanticTokenSpec{
	highlight.Keyword:          {tokenType: "keyword"},
	highlight.Function:         {tokenType: "function"},
	highlight.DataType:         {tokenType: "type"},
	highlight.Identifier:       {tokenType: "variable"},
	highlight.QuotedIdentifier: {tokenType: "variable"},
	highlight.String:           {tokenType: "string"},
	highlight.Number:           {tokenType: "number"},
	highlight.Constant:         {tokenType: "keyword", modifiers: []string{"readonly"}}, // TRUE, FALSE, NULL
	highlight.Operator:         {tokenType: "operator"},
	highlight.Comment:          {tokenType: "comment"},
	highlight.Placeholder:      {tokenType: "parameter"},
}

// semanticTokenEncoding is the legend index and modifier bitset of a category.
type semanticTokenEncoding struct {
	tokenType uint32
	modifiers uint32
	ok        bool
}

// semanticLegend is the legend advertised in the initialize response, and
// semanticEncodings indexes each category's encoding in that legend.
var semanticLegend, semanticEncodings = buildSemanticLegend()

// buildSemanticLegend derives the legend from semanticTokenSpecs. Token types
// and modifiers are listed in order of first use when walking categories in
// declaration order, which keeps the legend deterministic.
func buildSemanticLegend() (SemanticTokensLegend, [256]semanticTokenEncoding) {
	legend := SemanticTokensLegend{TokenTypes: []string{}, TokenModifiers: []string{}}
	var encodings [256]semanticTokenEncoding
	typeIndex := make(map[string]uint32)
	modIndex := make(map[string]uint32)

	for _, cat := range highlight.Categories() {
		spec, ok := semanticTokenSpecs[cat]
		if !ok {
			continue
		}
		ti, seen := typeIndex[spec.tokenType]
		if !seen {
			ti = uint32(len(legend.TokenTypes))
			typeIndex[spec.tokenType] = ti
			legend.TokenTypes = append(legend.TokenTypes, spec.tokenType)
		}
		var mods uint32
		for _, m := range spec.modifiers {
			mi, seen := modIndex[m]
			if !seen {
				mi = uint32(len(legend.TokenModifiers))
				modIndex[m] = mi
				legend.TokenModifiers = append(legend.TokenModifiers, m)
			}
			mods |= 1 << mi
		}
		encodings[cat] = semanticTokenEncoding{tokenType: ti, modifiers: mods, ok: true}
	}
	return legend, encodings
}

// semanticTokensLegend returns a copy of the advertised legend so callers
// cannot mutate the shared tables.
func semanticTokensLegend() SemanticTokensLegend {
	return SemanticTokensLegend{
		TokenTypes:     append([]string(nil), semanticLegend.TokenTypes...),
		TokenModifiers: append([]string(nil), semanticLegend.TokenModifiers...),
	}
}

// semanticRuneWidth is the width of one non-ASCII rune in the negotiated
// position encoding: its UTF-8 byte length when utf8Pos, else its UTF-16 units.
func semanticRuneWidth(r rune, size int, utf8Pos bool) uint32 {
	if utf8Pos {
		return uint32(size)
	}
	return uint32(utf16.RuneLen(r))
}

// encodeSemanticTokens converts highlight spans over content to the LSP
// relative semantic token encoding. Each token is 5 uint32 values:
//
//	[deltaLine, deltaStartChar, length, tokenType, tokenModifiers]
//
// Lines and characters are 0-based and characters are counted in UTF-16 code
// units, the LSP default position encoding. "\n", "\r\n" and a lone "\r" all
// end a line. Spans covering several lines (block comments, multi-line
// strings) are split into one token per line because clients are not required
// to support multi-line tokens. Zero-length tokens are never emitted.
//
// The emit block is deliberately written out twice (newline branch and
// end-of-span) so the hot loop stays free of closure calls; keep both copies
// in sync.
func encodeSemanticTokens(content string, spans []highlight.Span, utf8Pos bool) []uint32 {
	data := make([]uint32, 0, len(spans)*5)
	pos, line, char := 0, uint32(0), uint32(0)
	prevLine, prevChar := uint32(0), uint32(0)
	n := len(content)
	for _, sp := range spans {
		enc := semanticEncodings[sp.Category]
		if !enc.ok || sp.Start < 0 || sp.End > n || sp.Start >= sp.End {
			continue
		}
		// Advance to the span start.
		for pos < sp.Start {
			c := content[pos]
			switch {
			case c == '\n':
				pos++
				line++
				char = 0
			case c == '\r':
				pos++
				if pos < n && content[pos] == '\n' {
					pos++
				}
				line++
				char = 0
			case c < utf8.RuneSelf:
				pos++
				char++
			default:
				r, size := utf8.DecodeRuneInString(content[pos:])
				pos += size
				char += semanticRuneWidth(r, size, utf8Pos)
			}
		}
		segLine, segChar := line, char
		for pos < sp.End {
			c := content[pos]
			switch {
			case c == '\n' || c == '\r':
				before := char
				pos++
				if c == '\r' && pos < n && content[pos] == '\n' {
					pos++
				}
				line++
				char = 0
				if l := before - segChar; l != 0 {
					dl, dc := segLine-prevLine, segChar
					if dl == 0 {
						dc = segChar - prevChar
					}
					data = append(data, dl, dc, l, enc.tokenType, enc.modifiers)
					prevLine, prevChar = segLine, segChar
				}
				segLine, segChar = line, char
			case c < utf8.RuneSelf:
				pos++
				char++
			default:
				r, size := utf8.DecodeRuneInString(content[pos:])
				pos += size
				char += semanticRuneWidth(r, size, utf8Pos)
			}
		}
		if l := char - segChar; l != 0 {
			dl, dc := segLine-prevLine, segChar
			if dl == 0 {
				dc = segChar - prevChar
			}
			data = append(data, dl, dc, l, enc.tokenType, enc.modifiers)
			prevLine, prevChar = segLine, segChar
		}
	}
	return data
}
