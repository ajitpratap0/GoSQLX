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
	"io"
	"log"
	"strings"
	"testing"
)

// A malformed document notification is logged by its size: its text can hold a
// password, and the log is a file.
func TestMalformedParamsAreNotLogged(t *testing.T) {
	for _, method := range []string{
		"textDocument/didOpen", "textDocument/didChange", "textDocument/didClose", "textDocument/didSave",
		"workspace/didChangeConfiguration", "workspace/didChangeWatchedFiles",
	} {
		var logged bytes.Buffer
		s := NewServer(strings.NewReader(""), io.Discard, log.New(&logged, "", 0))
		s.handleMessage(json.RawMessage(`{"jsonrpc":"2.0","method":"` + method + `","params":["CREATE USER u IDENTIFIED BY 'S3cretPw'"]}`))
		if !strings.Contains(logged.String(), "failed to parse params") {
			t.Errorf("%s: the failure is not logged: %s", method, logged.String())
		}
		if strings.Contains(logged.String(), "S3cretPw") {
			t.Errorf("%s: the log holds the document text: %s", method, logged.String())
		}
	}
}
