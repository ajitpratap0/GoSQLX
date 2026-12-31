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
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lintWorkspace is a server whose client opened one folder.
func lintWorkspace(t *testing.T, settings string) (s *dialectTestServer, dir string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GOSQLX_CONFIG", "")
	if settings != "" {
		writeLintSettings(t, dir, settings)
	}
	out := &countingWriter{}
	server := NewServer(strings.NewReader(""), out, log.New(io.Discard, "", 0))
	params := fmt.Sprintf(`{"workspaceFolders":[{"uri":%q,"name":"w"}],"initializationOptions":{"lintProfile":"core"}}`, fileURI(dir))
	if _, err := server.handler.HandleRequest("initialize", json.RawMessage(params)); err != nil {
		t.Fatal(err)
	}
	return &dialectTestServer{Server: server, out: out}, dir
}

func fileURI(path string) string {
	return "file:///" + strings.TrimPrefix(filepath.ToSlash(path), "/")
}

func writeLintSettings(t *testing.T, dir, settings string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".gosqlx.yml"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
}

func codes(ds []Diagnostic) string {
	var out []string
	for _, d := range ds {
		out = append(out, fmt.Sprint(d.Code))
	}
	return strings.Join(out, " ")
}

func TestLintSettingsFromWorkspace(t *testing.T) {
	s, dir := lintWorkspace(t, "rules: {L007: {enabled: false}, L016: {enabled: true}}\nignore: ['old/*.sql']")
	for _, tc := range []struct{ path, want string }{
		{"q.sql", "L016"},
		{"sub/dir/q.sql", "L016"},
		{"old/q.sql", ""},
	} {
		uri := fileURI(filepath.Join(dir, tc.path))
		s.open(t, uri, "select * from t")
		if got := codes(s.lastDiagnostics(t, uri)); got != tc.want {
			t.Errorf("%s: diagnostics %q, want %q", tc.path, got, tc.want)
		}
	}
	// An unsaved document belongs to the workspace, another project does not.
	s.open(t, "untitled:Untitled-1", "select * from t")
	if got := codes(s.lastDiagnostics(t, "untitled:Untitled-1")); got != "L016" {
		t.Errorf("unsaved: diagnostics %q", got)
	}
	other := fileURI(filepath.Join(t.TempDir(), "q.sql"))
	s.open(t, other, "select * FROM t")
	if got := codes(s.lastDiagnostics(t, other)); got != "L007" {
		t.Errorf("outside the workspace: diagnostics %q", got)
	}
}

func TestLintSettingsChange(t *testing.T) {
	s, dir := lintWorkspace(t, "")
	uri := fileURI(filepath.Join(dir, "q.sql"))
	s.open(t, uri, "select 1")
	if got := codes(s.lastDiagnostics(t, uri)); got != "L007" {
		t.Fatalf("diagnostics %q", got)
	}
	changed := json.RawMessage(fmt.Sprintf(`{"changes":[{"uri":%q,"type":2}]}`, fileURI(filepath.Join(dir, ".gosqlx.yml"))))
	writeLintSettings(t, dir, "rules: {L007: {enabled: false}}")
	s.handler.HandleNotification("workspace/didChangeWatchedFiles", changed)
	if got := codes(s.lastDiagnostics(t, uri)); got != "" {
		t.Errorf("after the settings appeared: diagnostics %q", got)
	}
	writeLintSettings(t, dir, "rules: {L007: {params: {case: sideways}}}")
	s.handler.HandleNotification("workspace/didChangeWatchedFiles", changed)
	s.open(t, fileURI(filepath.Join(dir, "r.sql")), "select 1")
	if got := codes(s.lastDiagnostics(t, uri)); got != "L007" {
		t.Errorf("with a broken file: diagnostics %q", got)
	}
	if n := len(s.methodFrames(t, "window/showMessage")); n != 1 {
		t.Errorf("a broken file was reported %d times, want once", n)
	}
	s.handler.HandleNotification("workspace/didChangeWatchedFiles", json.RawMessage(`{`))
}

func TestLintIgnoreCommentInEditor(t *testing.T) {
	s, dir := lintWorkspace(t, "")
	uri := fileURI(filepath.Join(dir, "q.sql"))
	s.open(t, uri, "select 1; -- gosqlx:ignore L007\nselect 2")
	if ds := s.lastDiagnostics(t, uri); len(ds) != 1 || ds[0].Range.Start.Line != 1 {
		t.Errorf("diagnostics %+v, want one on the second line", ds)
	}
}

func TestURIPath(t *testing.T) {
	for uri, want := range map[string]string{
		"file:///a%20b/q.sql":  "/a b/q.sql",
		"file:///c%3A/x/q.sql": "c:/x/q.sql",
		"file://host/s/q.sql":  "//host/s/q.sql",
		"untitled:Untitled-1":  "",
		"file://":              "",
		"%":                    "",
	} {
		if got := filepath.ToSlash(uriPath(uri)); got != want {
			t.Errorf("uriPath(%q) = %q, want %q", uri, got, want)
		}
	}
}
