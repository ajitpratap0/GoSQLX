// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestFormatSettings(t *testing.T) {
	const uri = "file:///format.sql"
	const source = "create table Items (Id int primary key, Name text not null default 'NOT NULL')"
	s := newDialectServer(t, `{"format":{"indentSize":3,"uppercaseKeywords":false}}`, false)
	s.open(t, uri, source)
	check := func(settings string, indent int, lower bool) {
		t.Helper()
		if settings != "" {
			s.changeConfig(settings)
		}
		edits, err := s.handler.handleFormatting(json.RawMessage(fmt.Sprintf(
			`{"textDocument":{"uri":%q},"options":{"tabSize":5,"insertSpaces":true}}`, uri)))
		if err != nil || len(edits) != 1 {
			t.Fatalf("got %d edits, error %v", len(edits), err)
		}
		pad := strings.Repeat(" ", indent)
		want := "CREATE TABLE Items (\n" + pad + "Id int PRIMARY KEY,\n" + pad + "Name text NOT NULL DEFAULT 'NOT NULL'\n)"
		if lower {
			want = "create table Items (\n" + pad + "Id int primary key,\n" + pad + "Name text not null default 'NOT NULL'\n)"
		}
		if got := edits[0].NewText; got != want {
			t.Errorf("after %s got:\n%s\nwant:\n%s", settings, got, want)
		}
	}
	check("", 3, true)
	check(`{"gosqlx":{"format":{"indentSize":7}}}`, 7, true)
	for _, bad := range []string{"0", "17", "2.5", `"4"`, "true"} {
		check(`{"gosqlx":{"format":{"indentSize":`+bad+`,"uppercaseKeywords":"yes"}}}`, 7, true)
	}
	check(`{"gosqlx":{"lintProfile":"core"}}`, 7, true)
	check(`{"gosqlx":{"format":{"indentSize":null,"uppercaseKeywords":true}}}`, 5, false)
	check(`{"gosqlx":{"dialect":"mysql","format":{"uppercaseKeywords":false}}}`, 5, true)
	check(`{"gosqlx":{"format":{"uppercaseKeywords":null}}}`, 5, false)
}

func TestCompletionAtEndOfLine(t *testing.T) {
	const uri = "file:///complete.sql"
	for _, tc := range []struct {
		name, text string
		pos        Position
	}{
		{"last line", "SELECT 1;\nsel", Position{Line: 1, Character: 3}},
		{"before a newline", "sel\nFROM t", Position{Character: 3}},
		{"before CRLF", "sel\r\nFROM t", Position{Character: 3}},
		{"after an emoji", "'\U0001F600' sel", Position{Character: 8}},
		{"past the end", "sel", Position{Character: 50}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDialectServer(t, "", false)
			s.open(t, uri, tc.text)
			params, err := json.Marshal(CompletionParams{TextDocumentPositionParams: TextDocumentPositionParams{
				TextDocument: TextDocumentIdentifier{URI: uri}, Position: tc.pos}})
			if err != nil {
				t.Fatal(err)
			}
			list, err := s.handler.handleCompletion(params)
			if err != nil {
				t.Fatal(err)
			}
			if len(list.Items) == 0 || list.IsIncomplete {
				t.Fatalf("got %d items, incomplete %v", len(list.Items), list.IsIncomplete)
			}
			for _, item := range list.Items {
				if !strings.HasPrefix(strings.ToLower(item.Label), "sel") {
					t.Errorf("offered %q for sel", item.Label)
				}
			}
		})
	}
}
