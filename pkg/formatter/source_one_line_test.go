// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestSourceOnOneLineKeepsRendering checks the premise of sourceOnOneLine:
// when the source tokens of a statement follow each other on one line,
// verbatimLayout without comments returns the rendering unchanged or fails,
// so callers may keep the rendering without tokenizing it.
func TestSourceOnOneLineKeepsRendering(t *testing.T) {
	sources := []struct{ sql, dialect string }{
		{"SET NOCOUNT ON", "sqlserver"},
		{"DBCC CHECKDB (N'db') WITH NO_INFOMSGS", "sqlserver"},
		{"ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY-MM-DD'", "oracle"},
		{"VACUUM (VERBOSE, ANALYZE) public.t;", "postgresql"},
		{"SHOW VARIABLES LIKE 'max_%'", "mysql"},
		{"SELECT 'a\nb' AS s FROM t", "postgresql"},
		{"SET x = 1\nSET y = 2", "sqlserver"},
		{"BEGIN\n  NULL;\nEND;", "oracle"},
	}
	for _, c := range sources {
		tkz := tokenizer.GetTokenizer()
		tkz.KeepExecutableComments(true)
		tkz.SetDialect(keywords.SQLDialect(c.dialect))
		tokens, err := tkz.TokenizeString(c.sql)
		if err != nil {
			tokenizer.PutTokenizer(tkz)
			t.Fatalf("%q: %v", c.sql, err)
		}
		last := len(tokens) - 1
		if last >= 0 && tokens[last].Token.Type == models.TokenTypeEOF {
			last--
		}
		it := item{first: 0, last: last, term: -1}
		var words []string
		for _, tok := range tokens[:last+1] {
			words = append(words, tok.Token.Value)
		}
		joined := strings.Join(words, " ")
		renderings := []string{joined, strings.ToUpper(joined), joined + ";", "  " + joined + "  ", strings.Join(words, "  "), "SELECT 1"}
		oneLine := sourceOnOneLine(it, tokens)
		for _, rendered := range renderings {
			text, ok := verbatimLayout(rendered, it, tokens, nil, c.dialect, 0)
			if oneLine && ok && text != rendered {
				t.Errorf("%q rendered %q: one-line source laid out as %q", c.sql, rendered, text)
			}
		}
		tokenizer.PutTokenizer(tkz)
	}
	if sourceOnOneLine(item{empty: true}, nil) || sourceOnOneLine(item{first: 2, last: 1}, nil) || sourceOnOneLine(item{first: 0, last: 3}, nil) {
		t.Error("sourceOnOneLine accepted an empty or out-of-range item")
	}
}
