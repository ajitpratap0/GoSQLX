// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

// BenchmarkLSPJSONRPCRoundTrip measures one framed JSON-RPC message through
// the server: Content-Length framing, request decode, dispatch, handler params
// decode, response encode and write. It is the benchmark for comparing the
// encoding/json engines on Go 1.27:
//
//	GOEXPERIMENT=nojsonv2 go test -run '^$' -bench LSPJSONRPCRoundTrip -benchmem -count 10 ./pkg/lsp
//	go test -run '^$' -bench LSPJSONRPCRoundTrip -benchmem -count 10 ./pkg/lsp
func BenchmarkLSPJSONRPCRoundTrip(b *testing.B) {
	const uri = "file:///roundtrip.sql"
	doc := "SELECT u.id, u.name, COUNT(o.id) AS orders\nFROM users u\nLEFT JOIN orders o ON o.user_id = u.id\nWHERE u.active = true\nGROUP BY u.id, u.name\nORDER BY orders DESC\nLIMIT 10;\n"

	rpc := func(id int, method string, params any) []byte {
		msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if id != 0 {
			msg["id"] = id
		}
		body, err := json.Marshal(msg)
		if err != nil {
			b.Fatalf("marshal: %v", err)
		}
		return []byte(robustnessFrame(string(body)))
	}
	change := func(version int, r Range, text string) []byte {
		return rpc(0, "textDocument/didChange", DidChangeTextDocumentParams{
			TextDocument:   VersionedTextDocumentIdentifier{TextDocumentIdentifier: TextDocumentIdentifier{URI: uri}, Version: version},
			ContentChanges: []TextDocumentContentChangeEvent{{Range: &r, Text: text}},
		})
	}
	// An insert/delete pair at the start of line 3 keeps the document size fixed.
	pos := Position{Line: 2, Character: 0}
	insert := change(2, Range{Start: pos, End: pos}, " ")
	remove := change(3, Range{Start: pos, End: Position{Line: 2, Character: 1}}, "")
	hover := rpc(1, "textDocument/hover", TextDocumentPositionParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
		Position:     Position{Line: 0, Character: 2}, // on SELECT
	})

	setup := func(b *testing.B) (*Server, *bytes.Reader) {
		b.Helper()
		srv := NewServer(bytes.NewReader(nil), io.Discard, nil)
		srv.Documents().Open(uri, "sql", 1, doc)
		return srv, bytes.NewReader(nil)
	}
	// roundTrip reads one frame through the server's own reader and handles it.
	roundTrip := func(b *testing.B, srv *Server, rd *bytes.Reader, frame []byte) {
		rd.Reset(frame)
		srv.reader.Reset(rd)
		// Keep the rate limiter out of the measurement; the window resets
		// itself on the next check.
		srv.rateMu.Lock()
		srv.lastReset = time.Time{}
		srv.rateMu.Unlock()
		msg, err := srv.readMessage()
		if err != nil {
			b.Fatalf("readMessage: %v", err)
		}
		srv.handleMessage(msg)
	}

	b.Run("didChange", func(b *testing.B) {
		srv, rd := setup(b)
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			if i&1 == 0 {
				roundTrip(b, srv, rd, insert)
			} else {
				roundTrip(b, srv, rd, remove)
			}
			cancelDebounce(srv.handler)
		}
	})

	b.Run("hover", func(b *testing.B) {
		srv, rd := setup(b)
		b.ReportAllocs()
		for b.Loop() {
			roundTrip(b, srv, rd, hover)
		}
	})
}

// TestLSPJSONRPCRoundTripBenchFrames checks that the benchmark's frames do what
// it claims: the edit pair round-trips the document and hover answers.
func TestLSPJSONRPCRoundTripBenchFrames(t *testing.T) {
	var out robustnessBuffer
	const uri = "file:///roundtrip.sql"
	frames := []string{
		`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"` + uri + `","languageId":"sql","version":1,"text":"SELECT 1\nFROM t\nWHERE x = 1\n"}}}`,
		`{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"` + uri + `","version":2},"contentChanges":[{"range":{"start":{"line":2,"character":0},"end":{"line":2,"character":0}},"text":" "}]}}`,
		`{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"` + uri + `","version":3},"contentChanges":[{"range":{"start":{"line":2,"character":0},"end":{"line":2,"character":1}},"text":""}]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"textDocument/hover","params":{"textDocument":{"uri":"` + uri + `"},"position":{"line":0,"character":2}}}`,
	}
	var input strings.Builder
	for _, f := range frames {
		input.WriteString(robustnessFrame(f))
	}
	srv := NewServer(strings.NewReader(input.String()), &out, nil)
	if err := srv.Run(); err != nil {
		t.Fatal(err)
	}
	cancelDebounce(srv.handler)
	if got, _ := srv.Documents().GetContent(uri); got != "SELECT 1\nFROM t\nWHERE x = 1\n" {
		t.Fatalf("edit pair did not restore the document: %q", got)
	}
	resp := robustnessResponses(t, out.snapshot())[1]
	if resp == nil || resp["result"] == nil {
		t.Fatalf("hover on SELECT returned no result: %v", resp)
	}
}
