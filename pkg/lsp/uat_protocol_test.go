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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func newTestServerIO(t *testing.T, input string) (*Server, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	return NewServer(strings.NewReader(input), out, log.New(io.Discard, "", 0)), out
}

func frame(body string) string { return fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body) }

func TestReadMessage_HeaderNameCaseInsensitive(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"shutdown"}`
	for _, header := range []string{
		"Content-Length: %d", "content-length: %d", "CONTENT-LENGTH: %d", "Content-Length : %d", "content-length:%d",
	} {
		t.Run(header, func(t *testing.T) {
			s, _ := newTestServerIO(t, fmt.Sprintf(header, len(body))+"\r\n\r\n"+body)
			msg, err := s.readMessage()
			if err != nil {
				t.Fatalf("readMessage: %v", err)
			}
			if string(msg) != body {
				t.Fatalf("got %q, want %q", msg, body)
			}
		})
	}
}

// Notifications count toward the rate limit, as they always have: the
// limiter guards against a flood of didOpen/didChange traffic. Within the
// limit every change is applied.
func TestDidChangeBurstWithinLimitIsApplied(t *testing.T) {
	s, _ := newTestServerIO(t, "")
	open := `{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///a.sql","languageId":"sql","version":1,"text":"SELECT 1"}}}`
	s.handleMessage(json.RawMessage(open))
	n := RateLimitRequests
	for i := 2; i <= n; i++ {
		msg := fmt.Sprintf(`{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///a.sql","version":%d},"contentChanges":[{"text":"SELECT %d"}]}}`, i, i)
		s.handleMessage(json.RawMessage(msg))
	}
	got, ok := s.Documents().GetContent("file:///a.sql")
	if !ok || got != fmt.Sprintf("SELECT %d", n) {
		t.Fatalf("document is stale: %q (ok=%v), want SELECT %d", got, ok, n)
	}
	// Over the limit a notification is dropped, not answered.
	s.handleMessage(json.RawMessage(`{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///a.sql","version":99999},"contentChanges":[{"text":"SELECT 0"}]}}`))
	if got, _ := s.Documents().GetContent("file:///a.sql"); got != fmt.Sprintf("SELECT %d", n) {
		t.Fatalf("notification over the rate limit was applied: %q", got)
	}
}

func TestRequestsStillRateLimitedWithError(t *testing.T) {
	s, out := newTestServerIO(t, "")
	req := json.RawMessage(`{"jsonrpc":"2.0","id":7,"method":"shutdown"}`)
	for i := 0; i < RateLimitRequests; i++ {
		s.handleMessage(req)
	}
	out.Reset()
	s.handleMessage(req)
	if !strings.Contains(out.String(), "rate limit exceeded") {
		t.Fatalf("expected a rate limit error response, got %q", out.String())
	}
}

func TestDiagnosticColumnsAreUTF16(t *testing.T) {
	content := "SELECT '😀' x y FROM t"
	_, err := gosqlx.Parse(content)
	if err == nil {
		t.Fatal("expected a parse error")
	}
	lines := strings.Split(content, "\n")
	d := createDiagnosticFromError(content, lines, err, 0, false)
	start := utf16ColToByte(lines[0], d.Range.Start.Character)
	if got := lines[0][start:]; !strings.HasPrefix(got, "y") {
		t.Fatalf("diagnostic start %d (UTF-16) points at %q, want the token y", d.Range.Start.Character, got)
	}
	// The emoji is 4 bytes but 2 UTF-16 units: "SELECT '😀' x " is 14 units.
	if d.Range.Start.Character != 14 {
		t.Fatalf("start character = %d, want 14", d.Range.Start.Character)
	}
}

func TestNegativePositionsDoNotFail(t *testing.T) {
	h, _, _ := lspBenchHandler(t, "", "SELECT 1")
	for _, method := range []string{"textDocument/hover", "textDocument/completion", "textDocument/signatureHelp"} {
		params := fmt.Sprintf(`{"textDocument":{"uri":%q},"position":{"line":-1,"character":-5}}`, benchURI)
		if _, err := h.HandleRequest(method, json.RawMessage(params)); err != nil {
			t.Errorf("%s with a negative position: %v", method, err)
		}
		params = fmt.Sprintf(`{"textDocument":{"uri":%q},"position":{"line":0,"character":-5}}`, benchURI)
		if _, err := h.HandleRequest(method, json.RawMessage(params)); err != nil {
			t.Errorf("%s with a negative character: %v", method, err)
		}
	}
}

func TestDocumentSymbolDetailIsStatementKind(t *testing.T) {
	cases := []struct{ sql, want string }{
		{"BEGIN TRY SELECT 1; END TRY BEGIN CATCH SELECT 2; END CATCH", "BEGIN TRY"},
		{"BEGIN SELECT 1; END", "BEGIN"},
		{"IF 1 = 1 SELECT 1", "IF"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			h, _, _ := lspBenchHandler(t, "sqlserver", tc.sql)
			got, err := h.handleDocumentSymbol(mustMarshal(t, DocumentSymbolParams{TextDocument: TextDocumentIdentifier{URI: benchURI}}))
			if err != nil || len(got) == 0 {
				t.Fatalf("symbols=%v err=%v", got, err)
			}
			if got[0].Detail != tc.want || strings.Contains(got[0].Detail, "*ast.") {
				t.Fatalf("detail = %q, want %q", got[0].Detail, tc.want)
			}
		})
	}
}
