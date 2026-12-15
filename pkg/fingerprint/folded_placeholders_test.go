// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"fmt"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// placeholderStyle renders the i-th bind parameter in one style. only lists
// the dialects in which the style is a bind parameter; nil means all. skip
// lists dialects in which the same spelling is something else and must keep
// its default normal form.
type placeholderStyle struct {
	name   string
	render func(i int) string
	only   []keywords.SQLDialect
	skip   []keywords.SQLDialect
	// loose lists dialects outside only whose tokenizer reads part of the
	// spelling as a bind of its own; their result is not pinned here.
	loose []keywords.SQLDialect
}

var placeholderStyles = []placeholderStyle{
	{name: "question", render: func(int) string { return "?" }},
	{name: "dollar", render: func(i int) string { return fmt.Sprintf("$%d", i) },
		// Snowflake $1 is a staged-file column position, not a bind.
		skip: []keywords.SQLDialect{keywords.DialectSnowflake}},
	{name: "colon_number", render: func(i int) string { return fmt.Sprintf(":%d", i) }},
	{name: "colon_name", render: func(i int) string { return fmt.Sprintf(":p%d", i) }},
	{name: "at_name", render: func(i int) string { return fmt.Sprintf("@p%d", i) },
		// Snowflake @name is a stage reference, not a bind; in PostgreSQL
		// and Redshift @ is the absolute-value operator.
		skip: []keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectPostgreSQL, keywords.DialectRedshift}},
	{name: "pyformat", render: func(int) string { return "%s" }},
	{name: "pyformat_named", render: func(i int) string { return fmt.Sprintf("%%(p%d)s", i) }},
	{name: "psycopg_binary", render: func(int) string { return "%b" }},
	{name: "question_number", render: func(i int) string { return fmt.Sprintf("?%d", i) }},
	{name: "colon_quoted", render: func(i int) string { return fmt.Sprintf(`:"Bind %d"`, i) },
		// Where "..." is a string, :"x" is no bind.
		skip: []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectBigQuery}},
	{name: "clickhouse_typed", render: func(i int) string { return fmt.Sprintf("{p%d:UInt32}", i) },
		only: []keywords.SQLDialect{keywords.DialectClickHouse},
		// Oracle and SQLite read :UInt32 as a named bind.
		loose: []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectSQLite}},
	{name: "mysql_quoted_variable", render: func(i int) string { return fmt.Sprintf("@'p%d'", i) },
		only: []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB}},
}

func styleSQL(s placeholderStyle) string {
	return fmt.Sprintf("SELECT a FROM t WHERE x = %s AND y IN (%s, %s) ORDER BY a LIMIT %s",
		s.render(1), s.render(2), s.render(3), s.render(4))
}

// TestFoldedPlaceholderStyles checks every bind-parameter style in every
// dialect: where it is a bind it folds to the same normal form as '?', where
// it is not it keeps its default (version-2) normal form.
func TestFoldedPlaceholderStyles(t *testing.T) {
	const want = "SELECT a FROM t WHERE x = ? AND y IN (?) ORDER BY a LIMIT ?"
	for _, s := range placeholderStyles {
		sql := styleSQL(s)
		for _, d := range foldedDialects {
			t.Run(s.name+"/"+string(d), func(t *testing.T) {
				got := folded(t, sql, d)
				binds := (s.only == nil || containsDialect(s.only, d)) && !containsDialect(s.skip, d)
				if binds {
					if got != want {
						t.Fatalf("folded(%q) = %q, want %q", sql, got, want)
					}
					return
				}
				if containsDialect(s.loose, d) {
					return
				}
				if base := tokensNormal(t, sql, d); got != base {
					t.Fatalf("folded(%q) = %q, want the default normal form %q", sql, got, base)
				}
			})
		}
	}
}

// TestFoldedStylesShareFingerprint checks the issue's example directly: the
// same query in different parameter styles has one folded fingerprint.
func TestFoldedStylesShareFingerprint(t *testing.T) {
	queries := map[keywords.SQLDialect][]string{
		keywords.DialectPostgreSQL: {"SELECT * FROM users WHERE id = $1", "SELECT * FROM users WHERE id = %s", "SELECT * FROM users WHERE id = %(id)s", "SELECT * FROM users WHERE id = :id", "SELECT * FROM users WHERE id = : id"},
		keywords.DialectMySQL:      {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = %s", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = @`id`", "SELECT * FROM users WHERE id = @'id'", `SELECT * FROM users WHERE id = @"id"`},
		keywords.DialectMariaDB:    {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = @`id`"},
		keywords.DialectSQLServer:  {"SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = ?"},
		keywords.DialectOracle:     {"SELECT * FROM users WHERE id = :1", "SELECT * FROM users WHERE id = :id", `SELECT * FROM users WHERE id = :"Id"`},
		keywords.DialectSQLite:     {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = ?1", "SELECT * FROM users WHERE id = :id", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = $1", "SELECT * FROM users WHERE id = $id"},
		keywords.DialectSnowflake:  {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = :1", "SELECT * FROM users WHERE id = :id"},
		"":                         {"SELECT a INTO :v FROM t", "SELECT a INTO ? FROM t", "SELECT a INTO @v FROM t"},
		keywords.DialectBigQuery:   {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = @id"},
		keywords.DialectClickHouse: {"SELECT * FROM users WHERE id = {id:UInt64}", "SELECT * FROM users WHERE id = ?"},
	}
	for d, qs := range queries {
		var first string
		for _, q := range qs {
			fp, err := fingerprint.FingerprintWithOptions(q, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
			if err != nil {
				t.Fatalf("%s %q: %v", d, q, err)
			}
			if first == "" {
				first = fp
				continue
			}
			if fp != first {
				t.Errorf("%s: %q fingerprint %s differs from %q's %s", d, q, fp, qs[0], first)
			}
		}
	}
}

// TestFoldedClickHouseBraces checks ClickHouse query parameters: the type
// must be a type name, and the parameter is one bind however it is spaced.
// ClickHouse runs SELECT {a\n:UInt8} + 1 and {a:Nullable(\nUInt8)} with
// --param_a=7 (8), and rejects {a:0} and {a:?} ("Expected one of:
// substitution type (identifier), data type"). It also rejects a brace in
// the type ({a:A { }}, {a:Map(String, UInt8 })}) and runs
// {a:Enum('x{' = 1)}, with or without a line break before the colon.
func TestFoldedClickHouseBraces(t *testing.T) {
	ch := []keywords.SQLDialect{keywords.DialectClickHouse}
	foldedPairs(t, ch, [][2]string{
		{"SELECT {a\n:UInt8} + 1", "SELECT ? + 1"},
		{"SELECT {a:Nullable(\nUInt8)} + 1", "SELECT ? + 1"},
		{"SELECT { a\r: DateTime64(3, 'UTC') } + 1", "SELECT ? + 1"},
		{"SELECT {a:UInt8} + 1", "SELECT ? + 1"},
	}, true)
	foldedPairs(t, ch, [][2]string{
		{"SELECT {a:0} + 1", "SELECT ? + 1"},
		{"SELECT {a\r:0} + 1", "SELECT ? + 1"},
		{"SELECT {'a': 1} + 1", "SELECT ? + 1"},
		// A brace in the type is not a type, in either spelling.
		{"SELECT {a:A { }} + 1", "SELECT ? + 1"},
		{"SELECT {a\n:A { }} + 1", "SELECT ? + 1"},
		{"SELECT {a:Map(String, UInt8 })} + 1", "SELECT ? + 1"},
	}, false)
	foldedPairs(t, ch, [][2]string{
		// A brace inside a quoted string of the type is part of the type.
		{"SELECT {a:Enum('x{' = 1)} + 1", "SELECT ? + 1"},
		{"SELECT {a\n:Enum('x{' = 1)} + 1", "SELECT ? + 1"},
	}, true)
	// Fuzz regression: v2 writes the split {A\r:0} as { A : ? }, which the
	// tokenizer reads as one brace token; neither is a parameter.
	// Likewise {A\n:A{} (testdata/fuzz/FuzzNormalizeFolded/c9fe26be13a0ce91)
	// is written as { A :A { }, one brace token whose type holds a brace.
	for _, sql := range []string{"{A\r:0}", "{ A : ? }", "{a\n:UInt8}", "{a:Map(String,\nUInt8)}", "{A\n:A{}", "{ A :A { }"} {
		first := folded(t, sql, keywords.DialectClickHouse)
		if again := folded(t, first, keywords.DialectClickHouse); again != first {
			t.Errorf("folded(%q) = %q is not a fixed point: %q", sql, first, again)
		}
	}
}

// TestFoldedClickHouseBraceQuestion checks that a brace whose type holds a
// '?' is no query parameter, in one token or split by a line break, so a
// bind folded inside a brace stays apart when the normal form is read back.
func TestFoldedClickHouseBraceQuestion(t *testing.T) {
	ch := keywords.DialectClickHouse
	for _, sql := range []string{"{A:A ?}", "{A\n:A ?}", "{A:A{A\n:A}}"} {
		n := folded(t, sql, ch)
		if n == "?" {
			t.Errorf("folded(%q) = %q, want the brace kept", sql, n)
		}
		if again := folded(t, n, ch); again != n {
			t.Errorf("folded(%q) = %q, read back %q", sql, n, again)
		}
	}
}
