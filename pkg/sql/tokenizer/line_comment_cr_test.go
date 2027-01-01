// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestLoneCRLineCommentPositions(t *testing.T) {
	const prefix = "SELECT 1 "
	const comment = "-- café"
	for _, d := range keywords.AllDialects() {
		for _, sep := range []string{"\r", "\r\n", "\n"} {
			tk, err := tokenizer.NewWithDialect(d)
			if err != nil {
				t.Fatal(err)
			}
			toks, err := tk.TokenizeString(prefix + comment + sep + "WHERE true")
			if err != nil || len(tk.Comments) != 1 {
				t.Fatalf("%s %q: %v, %v", d, sep, tk.Comments, err)
			}
			c := tk.Comments[0]
			if c.Start.Line != 1 || c.Start.Column != len(prefix)+1 || !c.Inline {
				t.Errorf("%s %q: start %+v", d, sep, c)
			}
			if sep == "\r" && d != keywords.DialectPostgreSQL && d != keywords.DialectRedshift && d != keywords.DialectDuckDB {
				if c.Text != comment+"\rWHERE true" || toks[2].Token.Type != models.TokenTypeEOF {
					t.Errorf("%s: changed CR boundary: %+v", d, c)
				}
				continue
			}
			text := comment
			end := models.Location{Line: 2, Column: 1}
			where := end
			switch sep {
			case "\r\n":
				text += "\r"
			case "\r":
				end = models.Location{Line: 1, Column: len(prefix+comment) + 1}
				where = end
				where.Column++
			}
			if c.Text != text || c.End != end || toks[2].Token.Type != models.TokenTypeWhere || toks[2].Start != where {
				t.Errorf("%s %q: comment=%+v, next=%+v", d, sep, c, toks[2])
			}
		}
	}
}
