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

package errors

// Help-URL coverage, builder-integration parity and allocation guards.

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// TestNewErrorHelpURL pins the help link format NewError and the builders use.
func TestNewErrorHelpURL(t *testing.T) {
	for _, code := range []ErrorCode{ErrCodeUnexpectedToken, ErrCodeExpectedToken, "E9999", ""} {
		want := fmt.Sprintf("https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#%s", code)
		if got := NewError(code, "m", models.Location{}).HelpURL; got != want {
			t.Errorf("NewError(%q).HelpURL = %q, want %q", code, got, want)
		}
		if got := helpURL(code); got != want {
			t.Errorf("helpURL(%q) = %q, want %q", code, got, want)
		}
	}
}

// TestHelpURLTableCoversAllCodes parses errors.go and checks that every
// ErrCode constant has a precomputed help link, so no known code falls back to
// the allocating path.
func TestHelpURLTableCoversAllCodes(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range vs.Names {
			if !strings.HasPrefix(name.Name, "ErrCode") || i >= len(vs.Values) {
				continue
			}
			lit, ok := vs.Values[i].(*ast.BasicLit)
			if !ok {
				continue
			}
			code, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				t.Fatalf("%s: %v", name.Name, uerr)
			}
			found++
			if _, ok := helpURLs[ErrorCode(code)]; !ok {
				t.Errorf("%s (%s) missing from helpURLs", name.Name, code)
			}
		}
		return true
	})
	if found < 20 {
		t.Fatalf("only %d ErrCode constants found; parser out of date?", found)
	}
	for code, u := range helpURLs {
		if want := "https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#" + string(code); u != want {
			t.Errorf("helpURLs[%q] = %q, want %q", code, u, want)
		}
	}
}

// TestNewContextErrorMatchesChain pins newContextError to the public
// NewError/WithContext/WithHint/WithCause chain it replaces, including a
// non-nil Context for an empty SQL string and unset Hint/Cause when empty.
func TestNewContextErrorMatchesChain(t *testing.T) {
	cause := errors.New("c")
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			for _, hint := range []string{"", "a hint"} {
				for _, c := range []error{nil, cause} {
					want := NewError(ErrCodeInvalidSyntax, "msg", loc).WithContext(sql, 3)
					if hint != "" {
						want = want.WithHint(hint)
					}
					if c != nil {
						want = want.WithCause(c)
					}
					got := newContextError(ErrCodeInvalidSyntax, "msg", loc, sql, 3, hint, c)
					if got.Context == nil {
						t.Fatalf("Context is nil for sql %q", sql)
					}
					sameError(t, fmt.Sprintf("sql=%q loc=%+v hint=%q cause=%v", sql, loc, hint, c), got, want)
				}
			}
		}
	}
}

// TestErrorTextParityHandBuilt renders hand-assembled errors (the public struct
// literal and With* paths, a nil Context, an empty Context.SQL, a missing
// HelpURL) through the old and new Error().
func TestErrorTextParityHandBuilt(t *testing.T) {
	var cases []*Error
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			base := NewError(ErrCodeExpectedToken, "expected X, got Y", loc)
			cases = append(cases,
				base,
				base.WithHint("h"),
				base.WithContext(sql, 0),
				base.WithContext(sql, 1).WithHint("h"),
				base.WithContext(sql, 5000).WithHint("h"),
				base.WithContext(sql, -3),
				&Error{Code: "E1", Message: "m", Location: loc, Context: &ErrorContext{SQL: sql, HighlightLen: 2}},
				&Error{Code: "E1", Message: "", Location: loc, Hint: "only hint"},
				&Error{Location: loc, HelpURL: "u"},
			)
		}
	}
	if len(cases) < 200 {
		t.Fatalf("corpus too small: %d", len(cases))
	}
	for i, e := range cases {
		if got, want := e.Error(), oracleErrorText(e); got != want {
			t.Fatalf("case %d (%+v ctx=%+v): Error() text differs:\n got: %q\nwant: %q", i, e.Location, e.Context, got, want)
		}
	}
}

// TestRenderContextTrimMatchesSuffixTrim checks the trimFinalNewline option
// against trimming the rendered block, and renderContext against the oracle
// with other line windows (formatter.go uses wider ones).
func TestRenderContextTrimMatchesSuffixTrim(t *testing.T) {
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			for _, win := range [][2]int{{0, 0}, {1, 1}, {2, 3}, {5, 0}, {0, 5}, {-1, -1}} {
				var got, want strings.Builder
				ga, gok := renderContext(&got, sql, loc, 2, win[0], win[1])
				wa, wok := oracleRenderContext(&want, sql, loc, 2, win[0], win[1])
				if ga != wa || gok != wok || got.String() != want.String() {
					t.Fatalf("renderContext(%q, %+v, %v) = (%d,%v,%q), want (%d,%v,%q)", sql, loc, win, ga, gok, got.String(), wa, wok, want.String())
				}
				var trimmed strings.Builder
				ta, tok := renderContextOpt(&trimmed, sql, loc, 2, win[0], win[1], true)
				wantTrim := want.String()
				if wa > 0 {
					wantTrim = strings.TrimSuffix(wantTrim, "\n")
				}
				if ta != wa || tok != wok || trimmed.String() != wantTrim {
					t.Fatalf("renderContextOpt trim (%q, %+v, %v) = (%d,%v,%q), want (%d,%v,%q)", sql, loc, win, ta, tok, trimmed.String(), wa, wok, wantTrim)
				}
			}
		}
	}
}

func TestRepeatRunsCoverBound(t *testing.T) {
	if len(spaces) == 0 || len(carets) == 0 {
		t.Fatal("empty run constants")
	}
	if strings.Trim(spaces, " ") != "" || strings.Trim(carets, "^") != "" {
		t.Fatal("run constants must be a single repeated byte")
	}
}

// TestErrorAllocations pins the allocation counts the rewrite achieves.
func TestErrorAllocations(t *testing.T) {
	loc := models.Location{Line: 2, Column: 4}
	const sql = "SELECT a\nFROM , b\nWHERE x"
	if n := testing.AllocsPerRun(100, func() { _ = InvalidSyntaxError("bad thing", loc, sql) }); n > 2 {
		t.Errorf("InvalidSyntaxError allocs = %v, want <= 2 (error + message)", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = UnterminatedStringError(loc, sql) }); n > 1 {
		t.Errorf("UnterminatedStringError allocs = %v, want 1 (the co-allocated error)", n)
	}
	e := InvalidSyntaxError("bad thing", loc, sql)
	if n := testing.AllocsPerRun(100, func() { _ = e.Error() }); n > 1 {
		t.Errorf("Error() allocs = %v, want 1 (the result string)", n)
	}
}

// TestErrorAllocationsLongLine guards the clipped-line path: rendering a line
// longer than contextMaxLine writes the window straight into the result and
// must not allocate a separate buffer per displayed line.
func TestErrorAllocationsLongLine(t *testing.T) {
	long := strings.Repeat("SELECT a, ", 80) + "FROM , b"
	sql := long + "\n" + long + "\n" + long
	loc := models.Location{Line: 2, Column: len(long) - 3}
	e := InvalidSyntaxError("bad thing", loc, sql)
	if n := testing.AllocsPerRun(100, func() { _ = e.Error() }); n > 1 {
		t.Errorf("Error() on clipped lines allocs = %v, want 1 (the result string)", n)
	}
	if !strings.Contains(e.Error(), contextEllipsis) {
		t.Fatal("expected the long lines to be clipped")
	}
}
