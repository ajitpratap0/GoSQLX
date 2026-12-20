// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// parseSummary renders what callers of both entry points read: the
// statements, the execute-line marks and their positions, or the error.
func parseSummary(tree *ast.AST, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	defer ast.ReleaseAST(tree)
	var b strings.Builder
	for _, stmt := range tree.Statements {
		fmt.Fprintf(&b, "%T\n", stmt)
	}
	fmt.Fprintf(&b, "%s\n", tree.SQL())
	fmt.Fprintf(&b, "execute=%v at %v\n", tree.ExecuteSlash, tree.ExecuteSlashPositions)
	return b.String()
}

// TestParseTokensWithSourceMatchesParseWithDialect checks that parsing the
// tokens a formatter already holds gives what ParseWithDialect gives for the
// same text, including the Oracle execute-line checks that read the source.
func TestParseTokensWithSourceMatchesParseWithDialect(t *testing.T) {
	inputs := []string{
		"SELECT 1 FROM dual",
		"SELECT 10 /\n2 FROM dual",
		"SELECT 10\n/ -- comment\n2 FROM dual",
		"SELECT 10\n/* comment */ /\n2 FROM dual",
		"SELECT 1 FROM dual\n/\nSELECT 2 FROM dual\n/\n",
		"SELECT 1 FROM dual;\n/\n",
		"\xef\xbb\xbfSELECT 1 FROM dual\n/\n",
		"BEGIN\n  NULL;\nEND;\n/\nSELECT 1 FROM dual",
		"SELECT /*! 1 */ 2 FROM dual",
		"-- only a comment",
		"SELECT FROM",
	}
	for _, dialect := range []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectPostgreSQL, "ORACLE"} {
		for _, sql := range inputs {
			want := parseSummary(parser.ParseWithDialect(sql, dialect))
			tkz := tokenizer.GetTokenizer()
			tkz.KeepExecutableComments(true)
			if d, err := keywords.ResolveDialect(string(dialect)); err == nil {
				tkz.SetDialect(d)
			}
			tokens, err := tkz.TokenizeString(sql)
			if err != nil {
				tokenizer.PutTokenizer(tkz)
				t.Fatalf("%s %q: tokenize: %v", dialect, sql, err)
			}
			got := parseSummary(parsehook.ParseTokensWithSource(tokens, sql, dialect))
			tokenizer.PutTokenizer(tkz)
			if got != want {
				t.Errorf("%s %q:\n got %s\nwant %s", dialect, sql, got, want)
			}
		}
	}
}

// TestParseTokensWithSourceUnknownDialect checks that an unknown dialect
// reports the error ParseWithDialect reports.
func TestParseTokensWithSourceUnknownDialect(t *testing.T) {
	const sql = "SELECT 1"
	_, wantErr := parser.ParseWithDialect(sql, "nosuchdialect")
	_, gotErr := parsehook.ParseTokensWithSource(nil, sql, "nosuchdialect")
	if wantErr == nil || gotErr == nil || gotErr.Error() != wantErr.Error() {
		t.Fatalf("got %v, want %v", gotErr, wantErr)
	}
	if fmt.Sprintf("%T", gotErr) != fmt.Sprintf("%T", wantErr) {
		t.Fatalf("error type %T, want %T", gotErr, wantErr)
	}
}
