// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
)

// An empty, blank, comment-only or lone-";" document holds no statements, as
// it does for the CLI, MCP, WASM and Python (#1051): no diagnostics, and
// formatting turns blank text into "" (a comment is kept).
func TestHandler_EmptyDocumentHasNoStatements(t *testing.T) {
	tests := []struct {
		name, content string
		wantEdit      bool   // formatting changes the document
		wantText      string // the new text when it does
	}{
		{"empty", "", false, ""},
		{"spaces", "   ", true, ""},
		{"newlines", "\n\n\t\n", true, ""},
		{"semicolon", ";", false, ""},
		{"comment", "-- c", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := newMockReadWriter()
			server := NewServer(mock.input, mock.output, log.New(io.Discard, "", 0))
			const uri = "file:///empty.sql"
			open, _ := json.Marshal(DidOpenTextDocumentParams{
				TextDocument: TextDocumentItem{URI: uri, LanguageID: "sql", Version: 1, Text: tt.content},
			})
			server.handler.HandleNotification("textDocument/didOpen", open)

			out := mock.output.String()
			if !strings.Contains(out, "publishDiagnostics") || !strings.Contains(out, `"diagnostics":[]`) {
				t.Errorf("didOpen of %q published %s; want no diagnostics", tt.content, out)
			}

			params, _ := json.Marshal(DocumentFormattingParams{
				TextDocument: TextDocumentIdentifier{URI: uri},
				Options:      FormattingOptions{TabSize: 2, InsertSpaces: true},
			})
			edits, err := server.handler.handleFormatting(params)
			if err != nil {
				t.Fatalf("formatting %q: %v", tt.content, err)
			}
			if !tt.wantEdit {
				if len(edits) != 0 {
					t.Errorf("formatting %q = %+v, want no change", tt.content, edits)
				}
				return
			}
			if len(edits) != 1 || edits[0].NewText != tt.wantText {
				t.Errorf("formatting %q = %+v, want one edit to %q", tt.content, edits, tt.wantText)
			}
		})
	}
}
