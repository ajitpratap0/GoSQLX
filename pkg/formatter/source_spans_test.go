// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestJoinWithCommentsVerbatimLinesWithoutComments(t *testing.T) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	tokens, err := tkz.TokenizeString("select 1;\n  PRINT\n    'ok'")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		marks          []bool
		rendered, want string
	}{
		{"relative indentation", []bool{false, true}, "PRINT 'ok'", "PRINT\n  'ok'"},
		{"changed tokens", []bool{false, true}, "PRINT 'new'", "PRINT 'new'"},
		{"no statement marked", []bool{false, false}, "PRINT 'ok'", "PRINT 'ok'"},
		{"incomplete marks", []bool{true}, "PRINT 'ok'", "PRINT 'ok'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmts := []string{"SELECT 1", tc.rendered}
			layout := formatter.CommentLayout{
				Dialect: "sqlserver", Terminator: ";", Gap: "\n",
				Verbatim: tc.marks, VerbatimLines: true,
			}
			got, err := formatter.JoinWithComments(stmts, tokens, nil, layout)
			if err != nil {
				t.Fatal(err)
			}
			if want := "SELECT 1;\n" + tc.want; got != want {
				t.Errorf("joined statements = %q, want %q", got, want)
			}
			if stmts[1] != tc.rendered {
				t.Errorf("caller rendering changed to %q", stmts[1])
			}
		})
	}
}

func TestJoinWithCommentsExecutableTail(t *testing.T) {
	for _, tc := range []struct{ name, gap string }{
		{"same line", " "},
		{"next line", "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const first = "select /*! SQL_NO_CACHE */ 1;"
			const tail = "/*!50000 SET @x=1 */"
			source := first + tc.gap + tail
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tkz.KeepExecutableComments(true)
			tkz.SetDialect(keywords.DialectMySQL)
			tokens, err := tkz.TokenizeString(source)
			if err != nil {
				t.Fatal(err)
			}
			layout := formatter.CommentLayout{
				Source: source, Dialect: "mysql", Terminator: ";", Gap: "\n",
				Terminated: []bool{true},
			}
			got, err := formatter.JoinWithComments([]string{"SELECT 1"}, tokens, tkz.Comments, layout)
			if err != nil {
				t.Fatal(err)
			}
			if got != source {
				t.Errorf("joined statements = %q, want %q", got, source)
			}
		})
	}
}
