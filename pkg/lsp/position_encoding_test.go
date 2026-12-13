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
	"io"
	"log"
	"strings"
	"testing"
)

// uninitializedServer returns a server that has not seen initialize yet.
func uninitializedServer() *dialectTestServer {
	out := &countingWriter{}
	return &dialectTestServer{Server: NewServer(strings.NewReader(""), out, log.New(io.Discard, "", 0)), out: out}
}

const emojiSQL = "SELECT '😀' x y FROM t"

func initializeResult(t *testing.T, params string) *InitializeResult {
	t.Helper()
	s, _ := newTestServerIO(t, "")
	res, err := s.handler.HandleRequest("initialize", json.RawMessage(params))
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	ir, ok := res.(*InitializeResult)
	if !ok {
		t.Fatalf("initialize result is %T", res)
	}
	return ir
}

func TestPositionEncodingNegotiation(t *testing.T) {
	cases := []struct {
		name, params string
		want         PositionEncodingKind
	}{
		{"no general capabilities", `{"capabilities":{}}`, ""},
		{"utf-16 only", `{"capabilities":{"general":{"positionEncodings":["utf-16"]}}}`, ""},
		{"utf-8 offered", `{"capabilities":{"general":{"positionEncodings":["utf-8","utf-16"]}}}`, PositionEncodingUTF8},
		{"utf-8 offered last", `{"capabilities":{"general":{"positionEncodings":["utf-32","utf-8"]}}}`, PositionEncodingUTF8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := initializeResult(t, tc.params).Capabilities.PositionEncoding; got != tc.want {
				t.Fatalf("positionEncoding = %q, want %q", got, tc.want)
			}
		})
	}
}

func diagnosticsFor(t *testing.T, initParams string) []Diagnostic {
	t.Helper()
	s := uninitializedServer()
	if _, err := s.handler.HandleRequest("initialize", json.RawMessage(initParams)); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	s.open(t, "file:///e.sql", emojiSQL)
	return s.lastDiagnostics(t, "file:///e.sql")
}

func TestPositionEncodingDiagnosticColumns(t *testing.T) {
	utf16Diags := diagnosticsFor(t, `{"capabilities":{}}`)
	utf8Diags := diagnosticsFor(t, `{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}`)
	if len(utf16Diags) == 0 || len(utf8Diags) == 0 {
		t.Fatalf("expected diagnostics, got utf16=%v utf8=%v", utf16Diags, utf8Diags)
	}
	// The emoji is 4 UTF-8 bytes but 2 UTF-16 units: columns differ by 2.
	if d := utf8Diags[0].Range.Start.Character - utf16Diags[0].Range.Start.Character; d != 2 {
		t.Fatalf("utf-8 column %d vs utf-16 column %d, want a difference of 2",
			utf8Diags[0].Range.Start.Character, utf16Diags[0].Range.Start.Character)
	}
	if want := strings.Index(emojiSQL, " y "); utf16Diags[0].Range.Start.Character > utf8Diags[0].Range.Start.Character || utf8Diags[0].Range.Start.Character > want+len(" y ") {
		t.Fatalf("utf-8 column %d outside the expected region (line offset %d)", utf8Diags[0].Range.Start.Character, want)
	}
}

func TestPositionEncodingIncrementalChangeUsesBytes(t *testing.T) {
	s := uninitializedServer()
	if _, err := s.handler.HandleRequest("initialize", json.RawMessage(`{"capabilities":{"general":{"positionEncodings":["utf-8"]}}}`)); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	s.open(t, "file:///c.sql", "SELECT '😀' FROM t")
	// Byte offsets: "SELECT '" is 8 bytes, the emoji occupies bytes 8..12.
	change := `{"textDocument":{"uri":"file:///c.sql","version":2},"contentChanges":[{"range":{"start":{"line":0,"character":8},"end":{"line":0,"character":12}},"text":"x"}]}`
	s.handler.HandleNotification("textDocument/didChange", json.RawMessage(change))
	got, _ := s.Documents().GetContent("file:///c.sql")
	if got != "SELECT 'x' FROM t" {
		t.Fatalf("content = %q", got)
	}
}

func TestUnknownDialectWarnsAndFallsBack(t *testing.T) {
	s := uninitializedServer()
	_, err := s.handler.HandleRequest("initialize", json.RawMessage(`{"capabilities":{},"initializationOptions":{"dialect":"fakesql"}}`))
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if n := len(s.methodFrames(t, "window/showMessage")); n != 1 {
		t.Fatalf("showMessage frames = %d, want 1", n)
	}
	if got := s.handler.currentDialect(); got != "generic" {
		t.Fatalf("dialect = %q, want generic", got)
	}
}

func TestDialectAliasAccepted(t *testing.T) {
	s := uninitializedServer()
	if _, err := s.handler.HandleRequest("initialize", json.RawMessage(`{"capabilities":{},"initializationOptions":{"dialect":"MSSQL"}}`)); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if got := string(s.handler.currentDialect()); got != "sqlserver" {
		t.Fatalf("dialect = %q, want sqlserver", got)
	}
	if n := len(s.methodFrames(t, "window/showMessage")); n != 0 {
		t.Fatalf("unexpected warning for a valid alias")
	}
}
