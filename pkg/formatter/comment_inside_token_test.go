// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The tokenizer folds U&'x' /* c */ UESCAPE '!' into one literal token and
// records the comment separately, so the comment lies inside a source token.
// Formatting used to index past the statement's tokens for it.
func TestCommentInsideUnicodeEscapeLiteral(t *testing.T) {
	tests := []struct {
		name, sql, want string
	}{
		{"block last", "SELECT U&'x' /* c */ UESCAPE '!'", "SELECT U&'x' UESCAPE '!' /* c */"},
		{"line last", "SELECT U&'x' -- c\n UESCAPE '!'", "SELECT U&'x' UESCAPE '!' -- c"},
		{"block name", "SELECT 1 AS U&\"x\" /* c */ UESCAPE '!'", "SELECT 1 AS U&\"x\" UESCAPE '!' /* c */"},
		{"block before alias", "SELECT U&'x' /* c */ UESCAPE '!' AS a FROM t", "SELECT U&'x' UESCAPE '!' /* c */ AS a\nFROM t"},
		{"line before alias", "SELECT U&'x' -- c\n UESCAPE '!' AS a FROM t", "SELECT U&'x' UESCAPE '!' -- c\nAS a\nFROM t"},
		{"where", "SELECT 1 FROM t WHERE a = U&'y' /* d */ UESCAPE '#'", "SELECT 1\nFROM t\nWHERE a = U&'y' UESCAPE '#' /* d */"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), keywords.DialectPostgreSQL)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if _, err := gosqlx.ParseWithDialect(got, keywords.DialectPostgreSQL); err != nil {
				t.Fatalf("output %q does not reparse: %v", got, err)
			}
		})
	}
}

// Comments written inside typed literals, collations and neighbouring
// multi-word constructs are kept and the output reparses, in every dialect
// and with the keyword-case and semicolon options.
func TestCommentsInsideLiteralsKeptAcrossDialects(t *testing.T) {
	dialects := []keywords.SQLDialect{"", keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse}
	sources := []string{
		"SELECT U&'x' %s UESCAPE '!'",
		"SELECT U&\"x\" %s UESCAPE '!' FROM t",
		"SELECT DATE %s '2020-01-01'",
		"SELECT INTERVAL %s '1' DAY",
		"SELECT INTERVAL '1' %s DAY",
		"SELECT a %s COLLATE \"C\" FROM t",
		"SELECT a COLLATE %s \"C\" FROM t",
		"SELECT TIMESTAMP %s '2020-01-01 00:00:00'",
		"SELECT CAST(a AS %s INT) FROM t",
	}
	opts := []gosqlx.FormatOptions{gosqlx.DefaultFormatOptions(), {IndentSize: 4, UppercaseKeywords: true, AddSemicolon: true}}
	for _, src := range sources {
		for _, comment := range []string{"/* c */", "-- c\n"} {
			sql := strings.Replace(src, "%s", comment, 1)
			want := strings.TrimSpace(comment)
			for _, d := range dialects {
				for _, o := range opts {
					got, err := gosqlx.FormatWithDialect(sql, o, d)
					if err != nil {
						continue // not valid in this dialect
					}
					if !strings.Contains(got, want) {
						t.Errorf("dialect %q: %q lost its comment: %q", d, sql, got)
					}
					if _, err := gosqlx.ParseWithDialect(got, d); err != nil {
						t.Errorf("dialect %q: %q formatted to %q, which does not reparse: %v", d, sql, got, err)
					}
				}
			}
		}
	}
}
