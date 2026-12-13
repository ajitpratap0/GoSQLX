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
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// DocumentManager manages open SQL documents in a thread-safe manner.
//
// DocumentManager provides centralized document state management for the LSP server.
// It handles document lifecycle events (open, change, close) and maintains the
// current content and version for each document.
//
// # Thread Safety
//
// All operations are protected by a read/write mutex:
//   - Read operations (Get, GetContent): Use read lock for concurrent access
//   - Write operations (Open, Update, Close): Use write lock for exclusive access
//
// This ensures safe concurrent access from multiple LSP request handlers.
//
// # Document Lifecycle
//
// Documents follow the LSP document lifecycle:
//  1. Open: Document opened in editor (textDocument/didOpen)
//  2. Update: Content changes as user edits (textDocument/didChange)
//  3. Close: Document closed in editor (textDocument/didClose)
//
// # Synchronization Modes
//
// The manager supports both synchronization modes:
//   - Full sync: Entire document content sent on each change
//   - Incremental sync: Only changed portions sent (more efficient)
//
// # Document Versioning
//
// Each document has a version number that increments with changes.
// This enables the server to:
//   - Detect stale diagnostics
//   - Handle out-of-order updates
//   - Verify diagnostic freshness
//
// # Content Caching
//
// Documents cache their line-split content to optimize:
//   - Position-to-offset conversions
//   - Word extraction for hover and completion
//   - Incremental change application
type DocumentManager struct {
	mu        sync.RWMutex
	documents map[string]*Document
	logger    *log.Logger // Set by NewServer before the manager is shared.

	// utf8Pos is set when the client negotiated positionEncoding "utf-8";
	// Character offsets are then byte offsets instead of UTF-16 code units.
	utf8Pos atomic.Bool
}

// Document represents an open SQL document with its current state.
//
// Document stores all information needed to process LSP requests for a
// single SQL file. It maintains the current content, version, and metadata.
//
// Fields:
//   - URI: Document identifier (file:// URI)
//   - LanguageID: Language identifier (typically "sql")
//   - Version: Monotonically increasing version number
//   - Content: Current full text content
//   - Lines: Cached line-split content for efficient position operations
//
// The Lines field is automatically synchronized with Content to avoid
// repeated string splitting operations.
//
// Lines is shared with the manager's current snapshot and must be treated as
// read-only. Update never mutates the slice in place; it replaces doc.Lines
// with a freshly split slice, so a snapshot stays internally consistent
// (Content and Lines were captured under the same lock) and remains valid
// after later Updates.
type Document struct {
	URI        string
	LanguageID string
	Version    int
	Content    string
	Lines      []string // Cached line splits; shared, read-only

	// utf8Pos mirrors DocumentManager.utf8Pos at snapshot time.
	utf8Pos bool
}

// NewDocumentManager creates a new document manager.
//
// This constructor initializes a DocumentManager with an empty document map.
// The returned manager is ready to handle document lifecycle events from LSP clients.
//
// Returns:
//   - *DocumentManager: A new document manager instance
//
// Thread Safety: The returned DocumentManager is fully thread-safe and ready
// for concurrent use by multiple LSP request handlers.
//
// Usage:
//
//	dm := NewDocumentManager()
//	dm.Open("file:///query.sql", "sql", 1, "SELECT * FROM users")
//
// Typically, this is called once when creating the LSP server, not for each
// document operation.
func NewDocumentManager() *DocumentManager {
	return &DocumentManager{
		documents: make(map[string]*Document),
	}
}

// Open adds a document to the manager.
//
// This method is called when the client sends a textDocument/didOpen notification.
// It stores the initial document state including URI, language, version, and content.
//
// Parameters:
//   - uri: Document URI (e.g., "file:///path/to/query.sql")
//   - languageID: Language identifier (typically "sql")
//   - version: Initial version number (starts at 1, increments with changes)
//   - content: Full document text content
//
// Thread Safety: This method uses a write lock to safely add documents
// concurrently from multiple goroutines.
//
// The document's content is cached in both raw form (Content) and split into
// lines (Lines) for efficient position-to-offset conversions.
//
// Example:
//
//	dm.Open("file:///query.sql", "sql", 1, "SELECT * FROM users WHERE active = true")
//
// If a document with the same URI already exists, it will be replaced with
// the new content and version.
func (dm *DocumentManager) Open(uri, languageID string, version int, content string) {
	dm.mu.Lock()
	defer dm.mu.Unlock()
	dm.documents[uri] = &Document{
		URI:        uri,
		LanguageID: languageID,
		Version:    version,
		Content:    content,
		Lines:      splitLines(content),
	}
}

// Update updates a document's content.
//
// This method is called when the client sends a textDocument/didChange notification.
// It applies content changes to an existing document and updates its version number.
//
// Parameters:
//   - uri: Document URI to update
//   - version: New version number (should be greater than current version)
//   - changes: Array of content changes to apply
//
// Thread Safety: This method uses a write lock to safely update documents
// concurrently from multiple goroutines.
//
// The method supports two synchronization modes:
//
// Full Sync (change.Range == nil):
//   - The entire document is replaced with change.Text
//   - Simple and robust, but sends more data over the network
//
// Incremental Sync (change.Range != nil):
//   - Only the specified range is replaced with change.Text
//   - More efficient for large documents with small edits
//   - Requires proper position-to-offset conversion
//
// Example - Full sync:
//
//	dm.Update("file:///query.sql", 2, []TextDocumentContentChangeEvent{
//	    {Text: "SELECT id, name FROM users WHERE active = true"},
//	})
//
// Example - Incremental sync:
//
//	dm.Update("file:///query.sql", 3, []TextDocumentContentChangeEvent{
//	    {
//	        Range: &Range{Start: Position{Line: 0, Character: 7}, End: Position{Line: 0, Character: 8}},
//	        Text:  "*",
//	    },
//	})
//
// If the document doesn't exist, this method does nothing. The document must
// first be opened with Open() before it can be updated.
//
// After applying changes, the Lines cache is automatically rebuilt for
// efficient subsequent operations.
func (dm *DocumentManager) Update(uri string, version int, changes []TextDocumentContentChangeEvent) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	doc, ok := dm.documents[uri]
	if !ok {
		return
	}

	doc.Version = version

	for _, change := range changes {
		if change.Range == nil {
			// Full document sync
			doc.Content = change.Text
			doc.Lines = splitLines(change.Text)
		} else {
			// Incremental sync
			if hasNegativePosition(change.Range) {
				if dm.logger != nil {
					dm.logger.Printf("Rejected document change: negative line or character in range %+v", *change.Range)
				}
				continue
			}
			doc.Content = applyChange(doc.Content, doc.Lines, change, dm.utf8Pos.Load())
			doc.Lines = splitLines(doc.Content)
		}
	}
}

// Close removes a document from the manager.
//
// This method is called when the client sends a textDocument/didClose notification.
// It removes the document from the internal map and releases associated resources.
//
// Parameters:
//   - uri: Document URI to close and remove
//
// Thread Safety: This method uses a write lock to safely remove documents
// concurrently from multiple goroutines.
//
// After closing a document, the server typically sends an empty diagnostics
// notification to clear any error markers in the editor:
//
//	dm.Close("file:///query.sql")
//	server.SendNotification("textDocument/publishDiagnostics", PublishDiagnosticsParams{
//	    URI:         "file:///query.sql",
//	    Diagnostics: []Diagnostic{},
//	})
//
// If the document doesn't exist, this method does nothing (safe to call redundantly).
//
// Once closed, the document must be re-opened with Open() before it can be
// accessed again. Attempting to Update() or Get() a closed document will fail.
func (dm *DocumentManager) Close(uri string) {
	dm.mu.Lock()
	defer dm.mu.Unlock()
	delete(dm.documents, uri)
}

// Get retrieves a snapshot of a document.
//
// The returned Document header is a fresh value, and Content and Lines were
// captured together under the same lock, so they are consistent with each
// other. Lines is shared with the manager's current snapshot and must be
// treated as read-only: Update never mutates it in place (it replaces
// doc.Lines with a freshly split slice), so the snapshot stays valid and
// unchanged after later Updates. Callers that only need the text should use
// GetContent.
func (dm *DocumentManager) Get(uri string) (*Document, bool) {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	doc, ok := dm.documents[uri]
	if !ok {
		return nil, false
	}
	// Copy the header under the lock. Content is an immutable string and Lines
	// is replaced (never mutated) by Update, so sharing the slice is race-free.
	return &Document{
		URI:        doc.URI,
		LanguageID: doc.LanguageID,
		Version:    doc.Version,
		Content:    doc.Content,
		Lines:      doc.Lines,
		utf8Pos:    dm.utf8Pos.Load(),
	}, true
}

// snapshots returns a snapshot (as returned by Get) of every open document,
// in no particular order.
func (dm *DocumentManager) snapshots() []*Document {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	docs := make([]*Document, 0, len(dm.documents))
	for _, doc := range dm.documents {
		docs = append(docs, &Document{
			URI:        doc.URI,
			LanguageID: doc.LanguageID,
			Version:    doc.Version,
			Content:    doc.Content,
			Lines:      doc.Lines,
			utf8Pos:    dm.utf8Pos.Load(),
		})
	}
	return docs
}

// GetContent retrieves a document's content
func (dm *DocumentManager) GetContent(uri string) (string, bool) {
	dm.mu.RLock()
	defer dm.mu.RUnlock()
	doc, ok := dm.documents[uri]
	if !ok {
		return "", false
	}
	return doc.Content, true
}

// splitLines splits content into lines, preserving line endings
func splitLines(content string) []string {
	if content == "" {
		return []string{""}
	}
	lines := strings.Split(content, "\n")
	return lines
}

// applyChange applies an incremental change to the document
func applyChange(content string, lines []string, change TextDocumentContentChangeEvent, utf8Pos bool) string {
	if change.Range == nil {
		return change.Text
	}
	if hasNegativePosition(change.Range) {
		return content
	}

	startOffset := min(positionToOffset(lines, change.Range.Start, utf8Pos), len(content))
	endOffset := min(positionToOffset(lines, change.Range.End, utf8Pos), len(content))
	// Be lenient with reversed ranges: replace the span between the endpoints.
	if startOffset > endOffset {
		startOffset, endOffset = endOffset, startOffset
	}

	// Build new content
	var result strings.Builder
	result.WriteString(content[:startOffset])
	result.WriteString(change.Text)
	if endOffset < len(content) {
		result.WriteString(content[endOffset:])
	}

	return result.String()
}

func hasNegativePosition(r *Range) bool {
	return r.Start.Line < 0 || r.Start.Character < 0 || r.End.Line < 0 || r.End.Character < 0
}

// positionToOffset converts an LSP position (UTF-16 code units, or bytes when
// utf8Pos is set) to a byte offset. Positions
// inside a surrogate pair round to the end of the rune. Out-of-range positions
// clamp to the line/document end, excluding CRLF terminators. Negative positions
// return zero; applyChange and Update reject them before calling this helper.
func positionToOffset(lines []string, pos Position, utf8Pos bool) int {
	if pos.Line < 0 || pos.Character < 0 {
		return 0
	}
	offset := 0
	for i := 0; i < pos.Line && i < len(lines); i++ {
		offset += len(lines[i])
		if i < len(lines)-1 {
			offset++ // Newline separators exist only between cached lines.
		}
	}
	if pos.Line >= len(lines) {
		return offset
	}
	line := lines[pos.Line]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return offset + colToByte(line, pos.Character, utf8Pos)
}

// byteColToUTF16 converts a byte offset within line to an LSP UTF-16 code unit
// offset. Offsets beyond the line clamp to its end; negative offsets are zero.
func byteColToUTF16(line string, col int) int {
	if col <= 0 {
		return 0
	}
	if col > len(line) {
		col = len(line)
	}
	units := 0
	for i := 0; i < col; {
		if line[i] < utf8.RuneSelf {
			i++
			units++
			continue
		}
		r, size := utf8.DecodeRuneInString(line[i:])
		i += size
		units++
		if r >= 0x10000 {
			units++
		}
	}
	return units
}

// byteToCol converts a byte offset within line to an LSP character offset in
// the negotiated encoding: bytes when utf8Pos, UTF-16 code units otherwise.
// Offsets beyond the line clamp to its end; negative offsets are zero.
func byteToCol(line string, col int, utf8Pos bool) int {
	if !utf8Pos {
		return byteColToUTF16(line, col)
	}
	return min(max(col, 0), len(line))
}

// colLen returns the length of s as an LSP character count in the negotiated
// encoding.
func colLen(s string, utf8Pos bool) int { return byteToCol(s, len(s), utf8Pos) }

// colToByte converts an LSP character offset within line in the negotiated
// encoding to a byte offset, clamping to the line. A position inside a
// multi-unit character rounds up to the end of that character.
func colToByte(line string, col int, utf8Pos bool) int {
	if !utf8Pos {
		return utf16ColToByte(line, col)
	}
	if col <= 0 {
		return 0
	}
	if col >= len(line) {
		return len(line)
	}
	for col < len(line) && !utf8.RuneStart(line[col]) {
		col++
	}
	return col
}

// utf16ColToByte converts an LSP UTF-16 offset within line to a byte offset,
// clamping to the line. A position inside a surrogate pair rounds up.
func utf16ColToByte(line string, col int) int {
	if col <= 0 {
		return 0
	}
	index, units := 0, 0
	for index < len(line) && units < col {
		if line[index] < utf8.RuneSelf {
			index++
			units++
			continue
		}
		r, size := utf8.DecodeRuneInString(line[index:])
		index += size
		units++
		if r >= 0x10000 {
			units++
		}
	}
	return index
}

// GetWordAtPosition returns the word at the given position.
//
// This method extracts the identifier or keyword at a specific cursor position,
// which is used for hover documentation and completion filtering.
//
// The method uses rune-based indexing to properly handle UTF-8 encoded SQL
// identifiers that may contain international characters.
//
// Word boundaries are defined as:
//   - Start: Beginning of line or non-word character
//   - End: End of line or non-word character
//   - Word characters: A-Z, a-z, 0-9, underscore
//
// Parameters:
//   - pos: The cursor position (0-based line and character indices)
//
// Returns:
//   - The word at the position, or empty string if:
//   - Position is out of bounds
//   - No word character at position
//   - Position is in whitespace
//
// Example:
//
//	doc.Content = "SELECT name FROM users"
//	word := doc.GetWordAtPosition(Position{Line: 0, Character: 9})
//	// Returns: "name"
//
// This method is safe for concurrent use as it operates on document fields
// without modifying state.
func (doc *Document) GetWordAtPosition(pos Position) string {
	if pos.Line < 0 || pos.Character < 0 || pos.Line >= len(doc.Lines) {
		return ""
	}

	line := doc.Lines[pos.Line]
	runes := []rune(line)

	// pos.Character counts UTF-16 code units (bytes for utf-8); convert to a rune index.
	charIdx := utf8.RuneCountInString(line[:colToByte(line, pos.Character, doc.utf8Pos)])
	if charIdx >= len(runes) {
		return ""
	}

	// Find word boundaries using rune indexing for UTF-8 safety
	start := charIdx
	end := charIdx

	// Move start backwards to find word start
	for start > 0 && isWordChar(runes[start-1]) {
		start--
	}

	// Move end forwards to find word end
	for end < len(runes) && isWordChar(runes[end]) {
		end++
	}

	if start == end {
		return ""
	}

	return string(runes[start:end])
}

// isWordChar returns true if c is a valid word character
func isWordChar(c rune) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_'
}
