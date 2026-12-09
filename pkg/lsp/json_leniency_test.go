// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Since Go 1.25 (default since 1.27) the v1 encoding/json API runs on the v2
// engine with v1 options. Editors are not strict JSON producers, so these
// tests pin the v1 input semantics the server relies on: invalid UTF-8 inside
// strings is replaced with U+FFFD, and for duplicate object names the last one
// wins. Plain encoding/json/v2 would reject both messages.

// runLeniencyServer feeds the framed bodies to a fresh server and returns it
// with the decoded responses keyed by id.
func runLeniencyServer(t *testing.T, bodies ...string) (*Server, map[int]map[string]any) {
	t.Helper()
	var input strings.Builder
	for _, body := range bodies {
		input.WriteString(robustnessFrame(body))
	}
	output := &robustnessBuffer{}
	server := NewServer(strings.NewReader(input.String()), output, nil)
	if err := server.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	cancelDebounce(server.handler)
	return server, robustnessResponses(t, output.snapshot())
}

func requireResult(t *testing.T, responses map[int]map[string]any, id int) {
	t.Helper()
	response, ok := responses[id]
	if !ok {
		t.Fatalf("no response for id %d; got ids %v", id, responseIDs(responses))
	}
	if errObj, ok := response["error"]; ok {
		t.Fatalf("id %d: want result, got error %v", id, errObj)
	}
	if _, ok := response["result"]; !ok {
		t.Fatalf("id %d: response has no result: %v", id, response)
	}
}

func responseIDs(responses map[int]map[string]any) []int {
	ids := make([]int, 0, len(responses))
	for id := range responses {
		ids = append(ids, id)
	}
	return ids
}

func TestJSONLeniency_InvalidUTF8ReplacedWithUFFFD(t *testing.T) {
	const uri = "file:///utf8.sql"
	server, responses := runLeniencyServer(t,
		`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"`+uri+`","languageId":"sql","version":1,"text":"SELECT 'a`+"\xff\xfe"+`b' FROM t"}}}`,
		// Invalid UTF-8 in a request must not turn into a JSON-RPC parse error.
		`{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"`+uri+`"},"position":{"line":0,"character":1},"x":"`+"\xc3"+`"}}`,
	)

	content, ok := server.Documents().GetContent(uri)
	if !ok {
		t.Fatalf("document %s was not opened", uri)
	}
	if want := "SELECT 'a\uFFFD\uFFFDb' FROM t"; content != want {
		t.Fatalf("content = %q, want %q", content, want)
	}
	requireResult(t, responses, 2)
}

func TestJSONLeniency_DuplicateNamesLastWins(t *testing.T) {
	const uri = "file:///dup.sql"
	server, responses := runLeniencyServer(t,
		`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"`+uri+`","languageId":"sql","version":1,"text":"SELECT 1","text":"SELECT 2"}}}`,
		// Duplicate top-level names: the last id and the last method are used.
		`{"jsonrpc":"2.0","id":1,"id":7,"method":"no/such/method","method":"textDocument/hover","params":{"textDocument":{"uri":"`+uri+`"},"position":{"line":0,"character":1}}}`,
	)

	content, ok := server.Documents().GetContent(uri)
	if !ok {
		t.Fatalf("document %s was not opened", uri)
	}
	if content != "SELECT 2" {
		t.Fatalf("content = %q, want the last duplicate %q", content, "SELECT 2")
	}
	if _, ok := responses[1]; ok {
		t.Fatalf("got a response for the first duplicate id 1: %v", responses[1])
	}
	requireResult(t, responses, 7)
}

// TestJSONLeniency_PackageStaysOnV1API guards the leniency above: the
// encoding/json/v2 and jsontext defaults reject both inputs, so production
// code in this package must keep using the v1 encoding/json API.
func TestJSONLeniency_PackageStaysOnV1API(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: bad import %s", name, imp.Path.Value)
			}
			if path == "encoding/json/v2" || path == "encoding/json/jsontext" {
				t.Errorf("%s imports %s; LSP input must keep v1 encoding/json semantics", name, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no production files checked")
	}
}
