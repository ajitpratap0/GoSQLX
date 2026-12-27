// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLintProfileChanges(t *testing.T) {
	const uri = "file:///users.sql"
	s := newDialectServer(t, "", true)
	s.open(t, uri, "DELETE FROM users")
	check := func(count int, code string, severity DiagnosticSeverity) {
		t.Helper()
		if got := len(s.methodFrames(t, "textDocument/publishDiagnostics")); got != count {
			t.Fatalf("published %d times, want %d", got, count)
		}
		ds := s.lastDiagnostics(t, uri)
		if code == "" {
			if ds == nil || len(ds) != 0 {
				t.Fatalf("want [], got %#v", ds)
			}
		} else if len(ds) != 1 || ds[0].Code != code || ds[0].Source != "gosqlx" || ds[0].Severity != severity || ds[0].Message == "" {
			t.Fatalf("want %s severity %d, got %+v", code, severity, ds)
		}
	}
	check(1, "", 0)
	s.changeConfig(`{"gosqlx":{"lintProfile":"core"}}`)
	check(2, "", 0)
	s.changeConfig(`{"gosqlx":{"lintProfile":"full","dialect":"mysql"}}`)
	check(3, "L011", SeverityError)
	for _, settings := range []string{`null`, `{"gosqlx":{}}`, `{"gosqlx":{"lintProfile":false}}`,
		`{"gosqlx":{"lintProfile":"invalid"}}`, `{"gosqlx":{"lintProfile":"full"}}`} {
		s.changeConfig(settings)
		check(3, "L011", SeverityError)
	}
	s.changeConfig(`{"gosqlx":{"dialect":"postgresql"}}`)
	check(4, "L011", SeverityError)
	s.changeConfig(`{"gosqlx":{"lintProfile":"off"}}`)
	check(5, "", 0)
	if got := len(s.methodFrames(t, "workspace/semanticTokens/refresh")); got != 2 {
		t.Errorf("got %d refreshes, want only the two dialect changes", got)
	}
}

func TestLintProfilePositions(t *testing.T) {
	const uri = "file:///unicode.sql"
	for _, tc := range []struct {
		encoding               string
		start, boundary, width int
	}{{"utf-16", 12, 99, 2}, {"utf-8", 14, 99, 4}} {
		t.Run(tc.encoding, func(t *testing.T) {
			s := uninitializedServer()
			params := fmt.Sprintf(`{"initializationOptions":{"lintProfile":"core"},"capabilities":{"general":{"positionEncodings":[%q]}}}`, tc.encoding)
			if _, err := s.handler.HandleRequest("initialize", json.RawMessage(params)); err != nil {
				t.Fatal(err)
			}
			s.open(t, uri, "SELECT 1;\r\nSELECT '😀' from users")
			ds := s.lastDiagnostics(t, uri)
			want := Range{Start: Position{Line: 1, Character: tc.start}, End: Position{Line: 1, Character: tc.start + 1}}
			if len(ds) != 1 || ds[0].Code != "L007" || ds[0].Severity != SeverityWarning || ds[0].Range != want {
				t.Fatalf("want keyword at %+v, got %+v", want, ds)
			}
			if actions := s.handler.getCodeActionsForDiagnostic(uri, ds[0]); len(actions) != 0 {
				t.Errorf("unexpected lint edits: %+v", actions)
			}
			// L005's byte limit falls inside the emoji.
			s.open(t, uri, "SELECT '"+strings.Repeat("x", 91)+"😀'")
			ds = s.lastDiagnostics(t, uri)
			want = Range{Start: Position{Character: tc.boundary}, End: Position{Character: tc.boundary + tc.width}}
			if len(ds) != 1 || ds[0].Code != "L005" || ds[0].Severity != SeverityInformation || ds[0].Range != want {
				t.Fatalf("want long line at %+v, got %+v", want, ds)
			}
		})
	}
}

func TestLintProfileDenseLine(t *testing.T) {
	// Different rules produce findings in rule order. Publish them in source
	// order so conversion can advance through each line just once.
	const gaps = 2048
	sql := "SELECT " + strings.Repeat("'😀',  ", gaps) + "1;\nSELECT '😀',  2"
	for _, utf8Pos := range []bool{false, true} {
		ds := (diagnosticSettings{profile: "core"}).lint("file:///dense.sql", sql, utf8Pos)
		found, stride := 0, 7
		if utf8Pos {
			stride = 9
		}
		for i, d := range ds {
			start := d.Range.Start
			if i > 0 {
				prev := ds[i-1].Range.Start
				if start.Line < prev.Line || start.Line == prev.Line && start.Character < prev.Character {
					t.Fatalf("out of order at %d: %+v after %+v", i, start, prev)
				}
			}
			if d.Code == "L010" {
				want := Position{Line: found / gaps, Character: 7 + stride*(found%gaps+1) - 2}
				if start != want || d.Range.End.Character != want.Character+1 {
					t.Fatalf("utf8=%v gap %d: got %+v, want %+v", utf8Pos, found, d.Range, want)
				}
				found++
			}
		}
		if found != gaps+1 {
			t.Fatalf("got %d gaps, want %d", found, gaps+1)
		}
	}
}

func TestLintProfileSyntaxAndDialect(t *testing.T) {
	const uri = "file:///syntax.sql"
	s := newDialectServer(t, `{"lintProfile":"full","dialect":"sqlserver"}`, false)
	s.open(t, uri, "SELECT TOP 10 * FROM [users]")
	found := false
	for _, d := range s.lastDiagnostics(t, uri) {
		found = found || d.Code == "L016"
	}
	if !found {
		t.Fatalf("missing SQL Server L016: %+v", s.lastDiagnostics(t, uri))
	}
	s.open(t, uri, "DELETE FROM users; select FROM WHERE (")
	ds := s.lastDiagnostics(t, uri)
	if len(ds) == 0 {
		t.Fatal("missing syntax diagnostics")
	}
	for _, d := range ds {
		if strings.HasPrefix(fmt.Sprint(d.Code), "L0") {
			t.Errorf("lint despite syntax error: %+v", d)
		}
	}
}

func TestLintProfilePendingEdit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const uri = "file:///pending.sql"
		s := newDialectServer(t, `{"lintProfile":"invalid"}`, false)
		s.open(t, uri, "delete FROM users")
		if ds := s.lastDiagnostics(t, uri); len(ds) != 0 {
			t.Fatalf("invalid initial profile enabled lint: %+v", ds)
		}
		edit := func(version int, sql string) {
			s.handler.HandleNotification("textDocument/didChange", mustMarshal(t, DidChangeTextDocumentParams{
				TextDocument:   VersionedTextDocumentIdentifier{TextDocumentIdentifier: TextDocumentIdentifier{URI: uri}, Version: version},
				ContentChanges: []TextDocumentContentChangeEvent{{Text: sql}},
			}))
		}
		edit(2, "DELETE FROM users")
		s.changeConfig(`{"gosqlx":{"lintProfile":"full"}}`)
		time.Sleep(time.Second)
		if ds := s.lastDiagnostics(t, uri); len(ds) != 1 || ds[0].Code != "L011" {
			t.Fatalf("expected L011 for current text, got %+v", ds)
		}
		edit(3, "SELECT 1")
		s.handler.HandleNotification("textDocument/didSave", json.RawMessage(`{"textDocument":{"uri":"file:///pending.sql"}}`))
		time.Sleep(time.Second)
		if ds := s.lastDiagnostics(t, uri); len(ds) != 0 {
			t.Fatalf("stale lint after save: %+v", ds)
		}
		edit(4, "DELETE FROM users")
		time.Sleep(time.Second)
		if ds := s.lastDiagnostics(t, uri); len(ds) != 1 || ds[0].Code != "L011" {
			t.Fatalf("missing lint after edit: %+v", ds)
		}
		if got := len(s.methodFrames(t, "textDocument/publishDiagnostics")); got != 4 {
			t.Fatalf("got %d publishes, want one each for open, config, save and final edit", got)
		}
		edit(5, "DELETE FROM users")
		s.handler.HandleNotification("textDocument/didSave", mustMarshal(t, DidSaveTextDocumentParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
			Text:         strings.Repeat(" ", MaxDocumentSize+1),
		}))
		time.Sleep(time.Second)
		if ds := s.lastDiagnostics(t, uri); len(ds) != 0 {
			t.Fatalf("oversized save retained stale diagnostics: %+v", ds)
		}
		s.changeConfig(`{"gosqlx":{"dialect":"mysql"}}`)
		if ds := s.lastDiagnostics(t, uri); len(ds) != 0 {
			t.Fatalf("configuration change restored stale lint: %+v", ds)
		}
		s.handler.HandleNotification("textDocument/didSave", json.RawMessage(`{"textDocument":{"uri":"file:///pending.sql"},"text":""}`))
		if doc, ok := s.Documents().Get(uri); !ok || doc.Version != 5 || doc.Content != "" {
			t.Fatal("save did not preserve the version and replace the contents")
		}
	})
}
