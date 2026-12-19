package lsp

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// The fast path must not trust a message whose position disagrees with the
// structured fields: it has to fall back to the regexes instead.
func TestWrappedErrorPosition_MessageMustMatchFields(t *testing.T) {
	pe := &parser.ParseError{Msg: "bad", TokenIdx: 3, Line: 2, Column: 3}
	se := errors.NewError(errors.ErrCodeUnexpectedToken, "bad", models.Location{Line: 2, Column: 3})
	syn := gosqlx.ErrSyntax.Error() + ": "
	cases := []struct {
		name   string
		err    error
		msg    string
		wantOK bool
	}{
		{"parse error exact", pe, syn + pe.Error(), true},
		{"parse error other line", pe, syn + "parse error at line 9, column 3 (token 3): bad", false},
		{"parse error other column", pe, syn + "parse error at line 2, column 9 (token 3): bad", false},
		{"parse error extra digit in column", pe, syn + "parse error at line 2, column 35 (token 3): bad", false},
		{"parse error extra digit in line", pe, syn + "parse error at line 27, column 3 (token 3): bad", false},
		{"structured exact", se, syn + se.Error(), true},
		{"structured other position", se, syn + "Error " + string(se.Code) + " at line 5, column 3: bad", false},
		{"structured extra digit", se, syn + "Error " + string(se.Code) + " at line 2, column 30: bad", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := wrappedErrorPosition(fmt.Errorf("%w", tc.err), tc.msg)
			if ok != tc.wantOK {
				t.Errorf("ok = %v, want %v", ok, tc.wantOK)
			}
		})
	}
}

// A request that matches nothing must not allocate a full-size list, and a
// selective prefix must return only its matches.
func TestCompletion_SmallResultsStayCompact(t *testing.T) {
	srv := setupTestServer()
	srv.Documents().Open("file:///c.sql", "sql", 1, "zzzzqqqq")
	params, err := json.Marshal(CompletionParams{TextDocumentPositionParams: TextDocumentPositionParams{
		TextDocument: TextDocumentIdentifier{URI: "file:///c.sql"},
		Position:     Position{Character: 4},
	}})
	if err != nil {
		t.Fatal(err)
	}
	list, err := srv.handler.handleCompletion(params)
	if err != nil || list.Items == nil || len(list.Items) != 0 || list.IsIncomplete {
		t.Fatalf("no-match completion: %d items, err %v; want empty non-nil list", len(list.Items), err)
	}
	allocs := testing.AllocsPerRun(20, func() {
		if _, err := srv.handler.handleCompletion(params); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 10 {
		t.Errorf("no-match completion allocs/op = %v, want few (no 100-item buffer)", allocs)
	}
}
