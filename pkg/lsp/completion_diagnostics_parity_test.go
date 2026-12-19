// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"encoding/json"
	stderrors "errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// referenceCompletion is handleCompletion's matching as it was before the
// list was pre-sized and capped while collecting: collect every match, then
// cut to 100.
func referenceCompletion(word string, d keywords.SQLDialect) *CompletionList {
	prefix := strings.ToUpper(word)
	lowerPrefix := strings.ToLower(word)
	items := []CompletionItem{}
	for _, kw := range sqlKeywords {
		if prefix == "" || strings.HasPrefix(strings.ToUpper(kw.Label), prefix) {
			items = append(items, kw)
		}
	}
	for _, kw := range dialectKeywordCompletions[d] {
		if prefix == "" || strings.HasPrefix(kw.Label, prefix) {
			items = append(items, kw)
		}
	}
	for _, snippet := range sqlSnippets {
		if lowerPrefix == "" || strings.HasPrefix(strings.ToLower(snippet.Label), lowerPrefix) {
			items = append(items, snippet)
		}
	}
	if len(items) > 100 {
		items = items[:100]
	}
	return &CompletionList{IsIncomplete: len(items) >= 100, Items: items}
}

func completionAt(t *testing.T, h *Handler, uri string, pos Position) *CompletionList {
	t.Helper()
	params, err := json.Marshal(CompletionParams{TextDocumentPositionParams: TextDocumentPositionParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
		Position:     pos,
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.HandleRequest("textDocument/completion", params)
	if err != nil {
		t.Fatal(err)
	}
	list, ok := res.(*CompletionList)
	if !ok {
		t.Fatalf("completion returned %T", res)
	}
	return list
}

// TestCompletion_EmptyPrefixOrder pins the empty-prefix list: the first 100
// candidates in keyword, dialect keyword, snippet order, flagged incomplete.
func TestCompletion_EmptyPrefixOrder(t *testing.T) {
	srv := setupTestServer()
	srv.Documents().Open("file:///empty.sql", "sql", 1, "")
	got := completionAt(t, srv.handler, "file:///empty.sql", Position{})

	var want []CompletionItem
	want = append(want, sqlKeywords...)
	want = append(want, sqlSnippets...)
	if len(want) < 100 {
		t.Fatalf("only %d candidates; the empty prefix no longer fills the list", len(want))
	}
	want = want[:100]
	if !reflect.DeepEqual(got.Items, want) {
		t.Errorf("empty-prefix items differ from the first 100 keywords and snippets")
	}
	if !got.IsIncomplete {
		t.Error("empty-prefix list of 100 items must be incomplete")
	}
	if got.Items[0].Label != sqlKeywords[0].Label {
		t.Errorf("first item = %q, want %q", got.Items[0].Label, sqlKeywords[0].Label)
	}
}

// TestCompletion_MatchesReference checks every one- and two-letter prefix
// (and the full label of each candidate) in every dialect against the
// collect-then-truncate reference, including IsIncomplete.
func TestCompletion_MatchesReference(t *testing.T) {
	words := []string{"", "x", "zz", "_"}
	for c := 'a'; c <= 'z'; c++ {
		words = append(words, string(c), strings.ToUpper(string(c)))
		for c2 := 'a'; c2 <= 'z'; c2++ {
			words = append(words, string(c)+string(c2))
		}
	}
	for _, item := range sqlKeywords {
		words = append(words, item.Label)
	}
	for _, item := range sqlSnippets {
		words = append(words, item.Label)
	}

	dialects := append([]keywords.SQLDialect{keywords.DialectGeneric}, keywords.AllDialects()...)
	for _, d := range dialects {
		for _, items := range dialectKeywordCompletions[d] {
			words = append(words, items.Label)
		}
	}

	for _, d := range dialects {
		srv := setupTestServer()
		srv.handler.setDialect(d)
		for _, word := range words {
			// Completion takes the word under the cursor; a non-word
			// character is not part of it, so skip words GetWordAtPosition
			// would split.
			if strings.ContainsFunc(word, func(r rune) bool { return !isWordChar(r) }) {
				continue
			}
			srv.Documents().Open("file:///c.sql", "sql", 1, word)
			// The cursor sits on the word's first character, so the whole
			// word is the prefix.
			got := completionAt(t, srv.handler, "file:///c.sql", Position{})
			want := referenceCompletion(word, d)
			if got.IsIncomplete != want.IsIncomplete || !reflect.DeepEqual(got.Items, want.Items) {
				t.Fatalf("dialect %s, word %q: got %d items (incomplete %v), want %d (incomplete %v)",
					d, word, len(got.Items), got.IsIncomplete, len(want.Items), want.IsIncomplete)
			}
		}
	}
}

// referenceDiagnostic is createDiagnosticFromError as it was before wrapped
// structured errors were read with errors.As: only unwrapped structured
// errors are read directly; everything else goes through the regexes.
func referenceDiagnostic(content string, lines []string, err error, defaultLine int, utf8Pos bool) Diagnostic {
	var line, char int
	var code any
	errMsg := err.Error()
	if pe, ok := err.(*parser.ParseError); ok {
		line = max(pe.Line-1, 0)
		char = max(pe.Column-1, 0)
		errMsg = pe.Msg
	} else if e, ok := err.(*errors.Error); ok {
		line = max(e.Location.Line-1, 0)
		char = max(e.Location.Column-1, 0)
		code = string(e.Code)
		errMsg = e.Message
	} else {
		line, char = extractPositionFromError(errMsg, content, defaultLine)
	}
	endChar := char + 1
	if line < len(lines) {
		lineContent := lines[line]
		if char < len(lineContent) {
			end := char
			for end < len(lineContent) && !isWhitespace(lineContent[end]) {
				end++
			}
			if end > char {
				endChar = end
			} else {
				endChar = len(lineContent)
			}
		} else {
			endChar = len(lineContent)
		}
	}
	if line < len(lines) {
		char = byteToCol(lines[line], char, utf8Pos)
		endChar = byteToCol(lines[line], endChar, utf8Pos)
	}
	return Diagnostic{
		Range:    Range{Start: Position{Line: line, Character: char}, End: Position{Line: line, Character: endChar}},
		Severity: SeverityError,
		Code:     code,
		Source:   "gosqlx",
		Message:  errMsg,
	}
}

// brokenDocuments returns invalid SQL for d: hand-written cases plus every
// real-world corpus statement of d cut at several points, so recovery yields
// both syntax and tokenizer errors.
func brokenDocuments(t *testing.T, d string) []string {
	t.Helper()
	docs := []string{
		"SELECT FROM",
		"SELECT * FROM users WHERE",
		"SELECT 'unterminated FROM t",
		"SELECT \"unterminated FROM t",
		"SELECT /* unterminated comment",
		"SELECT 1;\nSELEC 2;\nSELECT 3 FROM;\n",
		"SELECT a FROM t WHERE x = 1 AND\n\tGROUP BY 1\nORDER",
		"SELECT ä, 'x' FROM tab WHERE 😀 = 1",
		"INSERT INTO t VALUES (1,\nUPDATE t SET\nDELETE FROM",
		generateBrokenSQLDocument(40),
	}
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("benchcorpus.Default: %v", err)
	}
	stmts := set.RealWorld(d)
	if testing.Short() && len(stmts) > 40 {
		stmts = stmts[:40]
	}
	for _, st := range stmts {
		sql := st.SQL
		for _, frac := range []int{3, 2} {
			cut := len(sql) / frac
			for cut > 0 && cut < len(sql) && (sql[cut]&0xC0) == 0x80 {
				cut++
			}
			docs = append(docs, sql[:cut], sql[:cut]+"\nSELECT FROM;\n"+sql)
		}
	}
	return docs
}

// TestDiagnostics_WrappedErrorPositionParity checks, for recovery errors of
// broken documents in every dialect, that diagnostics are identical to the
// regex-based reference, and that the structured fast path is actually taken
// for the wrapped parser and tokenizer errors.
func TestDiagnostics_WrappedErrorPositionParity(t *testing.T) {
	dialects := []keywords.SQLDialect{keywords.DialectGeneric}
	for _, d := range keywords.AllDialects() {
		if d != keywords.DialectGeneric {
			dialects = append(dialects, d)
		}
	}
	var fast, total int
	for _, d := range dialects {
		corpus := string(d)
		if usesDefaultPipeline(d) {
			corpus = "postgresql"
		}
		for _, doc := range brokenDocuments(t, corpus) {
			_, errs := parseWithRecoveryForDialect(doc, d)
			lines := strings.Split(doc, "\n")
			for i, err := range errs {
				total++
				if _, _, ok := wrappedErrorPosition(err, err.Error()); ok {
					fast++
				}
				for _, utf8Pos := range []bool{false, true} {
					got := createDiagnosticFromError(doc, lines, err, i, utf8Pos)
					want := referenceDiagnostic(doc, lines, err, i, utf8Pos)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("dialect %s, error %q (utf8Pos %v):\n got  %+v\n want %+v", d, err, utf8Pos, got, want)
					}
				}
			}
		}
	}
	if total == 0 || fast == 0 {
		t.Fatalf("structured position path taken for %d of %d errors; want some", fast, total)
	}
	t.Logf("structured position path taken for %d of %d errors", fast, total)
}

// TestDiagnostics_WrappedErrorPositionShapes covers wrapped shapes the parser
// rarely produces: they must reach the same diagnostic as the regexes,
// whether or not the structured path accepts them.
func TestDiagnostics_WrappedErrorPositionShapes(t *testing.T) {
	content := "SELECT a\nFROM t line 7 column 3\nWHERE position 4"
	lines := strings.Split(content, "\n")
	se := func(line, col int) *errors.Error {
		return errors.NewError(errors.ErrCodeUnexpectedToken, "unexpected line 2, column 9", models.Location{Line: line, Column: col})
	}
	pe := func(line, col int, msg string) *parser.ParseError {
		return &parser.ParseError{Msg: msg, TokenIdx: 3, Line: line, Column: col}
	}
	wrap := func(sentinel, err error) error { return fmt.Errorf("%w: %w", sentinel, err) }
	cases := []struct {
		name   string
		err    error
		wantOK bool
	}{
		{"parse error", wrap(gosqlx.ErrSyntax, pe(2, 3, "bad")), true},
		{"parse error col 0", wrap(gosqlx.ErrSyntax, pe(3, 0, "bad")), true},
		{"parse error negative col", wrap(gosqlx.ErrSyntax, pe(2, -4, "bad")), true},
		{"parse error no line", wrap(gosqlx.ErrSyntax, pe(0, 5, "near line 2, column 4")), false},
		{"parse error no line, position", wrap(gosqlx.ErrSyntax, pe(0, 0, "at position 12")), false},
		{"parse error wrapping structured", wrap(gosqlx.ErrSyntax, &parser.ParseError{Msg: "x", Line: 3, Column: 2, Cause: se(1, 1)}), true},
		{"structured", wrap(gosqlx.ErrTokenize, se(2, 6)), true},
		{"structured line 0", wrap(gosqlx.ErrTokenize, se(0, 0)), true},
		{"structured negative line", wrap(gosqlx.ErrTokenize, se(-1, 4)), false},
		{"structured negative column", wrap(gosqlx.ErrSyntax, se(2, -1)), false},
		{"other sentinel", wrap(gosqlx.ErrTimeout, pe(2, 3, "bad")), false},
		{"double wrapped", wrap(stderrors.New("outer line 1"), wrap(gosqlx.ErrSyntax, pe(2, 3, "bad"))), false},
		{"plain", stderrors.New("broken at line 3, column 2"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, ok := wrappedErrorPosition(tc.err, tc.err.Error()); ok != tc.wantOK {
				t.Errorf("wrappedErrorPosition ok = %v, want %v", ok, tc.wantOK)
			}
			for _, utf8Pos := range []bool{false, true} {
				got := createDiagnosticFromError(content, lines, tc.err, 1, utf8Pos)
				want := referenceDiagnostic(content, lines, tc.err, 1, utf8Pos)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("utf8Pos %v:\n got  %+v\n want %+v", utf8Pos, got, want)
				}
			}
		})
	}
}
