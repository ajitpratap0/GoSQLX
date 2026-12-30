// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

func TestValidationEnable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const uri = "file:///off.sql"
		const invalid = "SELECT FROM WHERE ("
		s := newDialectServer(t, `{"validation":{"enable":false},"lintProfile":"full"}`, false)
		check := func(step string, want bool) {
			t.Helper()
			ds := s.lastDiagnostics(t, uri)
			if ds == nil || (len(ds) != 0) != want {
				t.Fatalf("%s: want diagnostics=%v, got %#v", step, want, ds)
			}
		}
		edit := func(version int, sql string) {
			s.handler.HandleNotification("textDocument/didChange", mustMarshal(t, DidChangeTextDocumentParams{
				TextDocument:   VersionedTextDocumentIdentifier{TextDocumentIdentifier: TextDocumentIdentifier{URI: uri}, Version: version},
				ContentChanges: []TextDocumentContentChangeEvent{{Text: sql}},
			}))
			time.Sleep(time.Second)
		}
		save := func() {
			s.handler.HandleNotification("textDocument/didSave", json.RawMessage(`{"textDocument":{"uri":"file:///off.sql"}}`))
		}

		s.open(t, uri, invalid)
		check("open while off", false)
		edit(2, invalid)
		check("edit while off", false)
		save()
		check("save while off", false)
		s.changeConfig(`{"gosqlx":{"lintProfile":"off","dialect":"mysql"}}`)
		check("other settings while off", false)

		s.changeConfig(`{"gosqlx":{"validation":{"enable":true}}}`)
		check("turned on", true)
		for _, ignored := range []string{`{"gosqlx":{}}`, `{"gosqlx":{"validation":{}}}`,
			`{"gosqlx":{"validation":{"enable":"false"}}}`} {
			s.changeConfig(ignored)
			check(ignored, true)
		}

		// A pending debounced validation must not restore diagnostics.
		s.handler.HandleNotification("textDocument/didChange", mustMarshal(t, DidChangeTextDocumentParams{
			TextDocument:   VersionedTextDocumentIdentifier{TextDocumentIdentifier: TextDocumentIdentifier{URI: uri}, Version: 3},
			ContentChanges: []TextDocumentContentChangeEvent{{Text: invalid}},
		}))
		s.changeConfig(`{"gosqlx":{"validation":{"enable":false}}}`)
		check("turned off", false)
		time.Sleep(time.Second)
		check("after debounce", false)
	})
}
