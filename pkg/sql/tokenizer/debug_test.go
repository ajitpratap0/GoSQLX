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

package tokenizer

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestSetLogger_Records(t *testing.T) {
	var buf bytes.Buffer
	debug := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	tokenize := func(tkz *Tokenizer) int {
		t.Helper()
		tokens, err := tkz.Tokenize([]byte("SELECT a\nFROM t"))
		if err != nil {
			t.Fatal(err)
		}
		return len(tokens)
	}
	lines := func() []string {
		out := strings.Split(strings.TrimSpace(buf.String()), "\n")
		buf.Reset()
		if len(out) == 1 && out[0] == "" {
			return nil
		}
		return out
	}

	tkz := GetTokenizer()
	defer PutTokenizer(tkz)

	tkz.SetLogger(debug)
	n := tokenize(tkz)
	got := lines()
	// The EOF token is appended after the loop and is not traced.
	if len(got) != n-1 {
		t.Fatalf("got %d records for %d tokens:\n%s", len(got), n, strings.Join(got, "\n"))
	}
	if want := `level=DEBUG msg=token type=models.Token start_line=1 start_col=1`; got[0] != want {
		t.Errorf("first record:\n got %s\nwant %s", got[0], want)
	}
	if want := `start_line=2 start_col=1`; !strings.HasSuffix(got[2], want) {
		t.Errorf("FROM record %q does not end with %q", got[2], want)
	}

	// A logger above Debug is consulted but records nothing.
	tkz.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	tokenize(tkz)
	if got := lines(); got != nil {
		t.Errorf("info-level logger recorded %q", got)
	}

	tkz.SetLogger(debug)
	tkz.SetLogger(nil)
	tokenize(tkz)
	if got := lines(); got != nil {
		t.Errorf("SetLogger(nil) still recorded %q", got)
	}

	// Tokenize resets the tokenizer first; the logger must survive that.
	tkz.SetLogger(debug)
	tkz.Reset()
	if n := tokenize(tkz); len(lines()) != n-1 {
		t.Error("Reset dropped the logger")
	}

	// The pool boundary clears it, like the dialect.
	pooled := GetTokenizer()
	pooled.SetLogger(debug)
	PutTokenizer(pooled)
	if pooled.traceToken != nil {
		t.Error("PutTokenizer kept the logger")
	}
}
