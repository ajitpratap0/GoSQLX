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

package gosqlx_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormatKeepsNeededQuotesAndLiterals pins the two rules of the formatter:
// a name the source delimited keeps its delimiters when the engine reserves
// it (or the delimited token may be a string), and a name the source wrote
// bare stays bare. Every case must also be idempotent.
func TestFormatKeepsNeededQuotesAndLiterals(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    []string // substrings the output must contain
		reject  []string // substrings the output must not contain
	}{
		{"postgres reserved words stay quoted", keywords.DialectPostgreSQL,
			`SELECT "window", "do" FROM t WHERE "returning" = 1`,
			[]string{`"window"`, `"do"`, `"returning"`}, nil},
		{"postgres non reserved word drops quotes", keywords.DialectPostgreSQL,
			`SELECT "name" FROM t`, []string{"name"}, []string{`"name"`}},
		{"sqlserver reserved words stay bracketed", keywords.DialectSQLServer,
			`SELECT [Open], [Schema] AS [File] FROM [dbo].[Function] WHERE [Public] = 1`,
			[]string{"[Open]", "[Schema]", "[File]", "[Function]", "[Public]"}, nil},
		{"oracle reserved words stay quoted", keywords.DialectOracle,
			`SELECT "DATE", "COMMENT", "SIZE", "NUMBER" FROM "T"`,
			[]string{`"DATE"`, `"COMMENT"`, `"SIZE"`, `"NUMBER"`}, []string{`"T"`}},
		{"sqlite reserved words stay quoted", keywords.DialectSQLite,
			`SELECT "isnull", "notnull" FROM t`, []string{`"isnull"`, `"notnull"`}, nil},
		{"sqlite double quoted string stays quoted", keywords.DialectSQLite,
			`SELECT * FROM t WHERE k = "gold"`, []string{`"gold"`}, nil},
		{"mysql double quoted string stays quoted", keywords.DialectMySQL,
			`SELECT * FROM t WHERE name = "Bob"`, []string{`"Bob"`}, nil},
		// BigQuery reads "..." as a string; it is written back as a string
		// literal, never as a bare name.
		{"bigquery double quoted string stays a string", keywords.DialectBigQuery,
			`SELECT * FROM t WHERE name = "Bob"`, []string{`'Bob'`}, []string{`= Bob`}},
		{"snowflake keyword alias stays bare", keywords.DialectSnowflake,
			`SELECT 1 AS share`, []string{"AS share"}, []string{`"share"`, "`share`"}},
		{"mariadb keyword alias stays bare", keywords.DialectMariaDB,
			`SELECT a AS share FROM t`, []string{"AS share"}, []string{`"share"`}},
		{"mysql next alias stays bare", keywords.DialectMySQL,
			`SELECT 1 AS next`, []string{"AS next"}, []string{`"next"`}},
		{"mysql backtick keyword alias keeps backticks", keywords.DialectMySQL,
			"SELECT 1 AS `select`", []string{"AS `select`"}, []string{`"select"`}},
		{"bigquery path is one token", keywords.DialectBigQuery,
			"SELECT a FROM `shop.orders`", []string{"`shop.orders`"}, nil},
		{"bigquery three part path is one token", keywords.DialectBigQuery,
			"SELECT a FROM `proj.ds.t`", []string{"`proj.ds.t`"}, nil},
		{"bigquery unicode escape written as the character", keywords.DialectBigQuery,
			`SELECT 'é' AS s`, []string{"'é'"}, []string{`\\`}},
		{"bigquery octal escape written as the character", keywords.DialectBigQuery,
			`SELECT '\101' AS s`, []string{"'A'"}, []string{`\\`}},
		{"bigquery keeps an escaped backslash", keywords.DialectBigQuery,
			`SELECT 'a\\b' AS s`, []string{`'a\\b'`}, nil},
		{"mysql keeps a real newline raw", keywords.DialectMySQL,
			"SELECT 'a\nb' AS s", []string{"'a\nb'"}, []string{`\n`}},
		{"mysql keeps an escaped newline escaped", keywords.DialectMySQL,
			`SELECT 'a\nb' AS s`, []string{`'a\nb'`}, []string{"'a\nb'"}},
		{"mariadb keeps an escaped newline escaped", keywords.DialectMariaDB,
			`SELECT 'a\nb' AS s`, []string{`'a\nb'`}, []string{"'a\nb'"}},
		{"bigquery writes an embedded quote with a backslash", keywords.DialectBigQuery,
			`SELECT 'it\'s' AS s`, []string{`'it\'s'`}, []string{`''`}},
		{"mysql still escapes a backslash", keywords.DialectMySQL,
			`SELECT 'a\\b' AS s`, []string{`'a\\b'`}, nil},
	}
	opts := gosqlx.DefaultFormatOptions()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := gosqlx.FormatWithDialect(tc.sql, opts, tc.dialect)
			if err != nil {
				t.Fatalf("format %q: %v", tc.sql, err)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("format %q = %q, want it to contain %q", tc.sql, got, w)
				}
			}
			for _, r := range tc.reject {
				if strings.Contains(got, r) {
					t.Errorf("format %q = %q, must not contain %q", tc.sql, got, r)
				}
			}
			again, err := gosqlx.FormatWithDialect(got, opts, tc.dialect)
			if err != nil {
				t.Fatalf("reformat %q: %v", got, err)
			}
			if again != got {
				t.Errorf("not idempotent: %q then %q", got, again)
			}
		})
	}
}

// TestFormatRefusesNamesWhoseDelimitersCannotBeKept pins that a name whose
// delimiters cannot be recorded makes format fail instead of writing a
// different name.
func TestFormatRefusesNamesWhoseDelimitersCannotBeKept(t *testing.T) {
	opts := gosqlx.DefaultFormatOptions()
	for _, sql := range []string{
		"SELECT a FROM `a.b.c.d.e.f.g.h.i.j`",
		"SELECT a FROM `a.b.c.d.e`.`f.g.h.i.j`",
		"INSERT INTO x.`a.b.c.d.e.f.g.h.i.j` (a) VALUES (1)",
		"DELETE FROM `a.b.c.d.e.f.g.h.i`.t WHERE a = 1",
	} {
		out, err := gosqlx.FormatWithDialect(sql, opts, keywords.DialectBigQuery)
		if err == nil {
			t.Errorf("format %q = %q, want an error", sql, out)
		}
		// The input stays valid: only formatting refuses it.
		if _, err := gosqlx.ParseWithDialect(sql, keywords.DialectBigQuery); err != nil {
			t.Errorf("parse %q: %v", sql, err)
		}
	}
	// A five-part name keeps every delimited part.
	got, err := gosqlx.FormatWithDialect(`SELECT "Srv".db.s.t.c FROM x`, opts, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatalf("five-part name: %v", err)
	}
	if !strings.Contains(got, `"Srv".db.s.t.c`) {
		t.Errorf("five-part name = %q, want the first part quoted", got)
	}
}
