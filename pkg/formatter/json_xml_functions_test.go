// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Include optional spellings such as AS and ASC that the general guide
// test permits renderers to normalize. Check both word order and case
// stability in lower-case mode too.
func TestJSONXMLWords(t *testing.T) {
	for _, tc := range []struct{ dialect, sql string }{
		{"postgresql", `SELECT * FROM json_table(js, '$[*]' AS root PASSING 1 AS x COLUMNS (id FOR ORDINALITY, a int PATH '$.a' DEFAULT 0 ON EMPTY, NESTED PATH '$.b[*]' AS n COLUMNS (c text PATH '$')) ERROR ON ERROR) AS jt`},
		{"postgresql", `SELECT JSON_ARRAYAGG(a ORDER BY k ASC NULL ON NULL RETURNING json), JSON_ARRAY(SELECT x FROM u ORDER BY x ASC RETURNING jsonb) FROM t`},
		{"postgresql", `SELECT json_query(js, '$.a' WITH WRAPPER OMIT QUOTES) FROM t`},
		{"oracle", `SELECT XMLSERIALIZE(CONTENT x AS CLOB INDENT SIZE = 2) FROM t`},
		{"oracle", `SELECT JSON_VALUE(d, '$.a' PASSING b AS "x" RETURNING NUMBER DEFAULT 0 ON ERROR NULL ON EMPTY) FROM t`},
		{"sqlserver", `SELECT * FROM OPENJSON(@j) WITH (a nvarchar(50) COLLATE Latin1_General_BIN2 '$.a')`},
		{"mysql", `SELECT JSON_VALUE(d, '$.a' RETURNING SIGNED NULL ON EMPTY ERROR ON ERROR) FROM t`},
	} {
		lower := ast.ReadableStyle()
		lower.KeywordCase = ast.KeywordLower
		for _, style := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle(), lower} {
			style.Dialect = tc.dialect
			out, words, err := formatGuide(tc.sql, style, false)
			if err != nil {
				t.Fatal(err)
			}
			again, kept, err := formatGuide(out, style, false)
			if err != nil || out != again || !slices.Equal(words, kept) {
				t.Errorf("%s\nfirst %s\nsecond %s\n%v", tc.sql, out, again, err)
			}
		}
	}
}
