// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestSharedNameQuoteParserRendering(t *testing.T) {
	for _, tt := range []struct{ sql, want string }{
		{`SELECT "key", "users", "user" FROM t`, `SELECT "key", users, "user" FROM t`},
	} {
		t.Run(tt.sql, func(t *testing.T) {
			tree, err := gosqlx.Parse(tt.sql)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if got := tree.SQL(); got != tt.want {
				t.Errorf("SQL()=%q, want %q", got, tt.want)
			}
		})
	}
}

// TestBareNameReTokenizes pins the soundness of the parser's shared quoting
// predicate: every name it renders bare must remain one unchanged identifier.
func TestBareNameReTokenizes(t *testing.T) {
	corpus, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	words := map[string]bool{"KEY": true, "QUALIFY": true}
	add := func(word string) {
		words[word] = true
		words[strings.ToLower(word)] = true
		words[strings.ToUpper(word)] = true
	}
	for _, list := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS} {
		for _, kw := range list {
			add(kw.Word)
		}
	}
	dialects := append([]keywords.SQLDialect{""}, keywords.AllDialects()...)
	for _, d := range dialects {
		for _, kw := range keywords.DialectKeywords(d) {
			add(kw.Word)
		}
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	var rejected int
	for _, st := range corpus.All() {
		// Probe both default tokenization and the statement's own dialect.
		for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.SQLDialect(st.Dialect)} {
			if st.Dialect == benchcorpus.GenericDialect && d != keywords.DialectPostgreSQL {
				d = keywords.DialectPostgreSQL
			}
			tkz.SetDialect(d)
			tokens, err := tkz.TokenizeString(st.SQL)
			if err != nil {
				rejected++
				continue // Lexically invalid corpus SQL cannot contribute words.
			}
			for _, tw := range tokens {
				tok := tw.Token
				if tok.Type == models.TokenTypeIdentifier || tok.Type == models.TokenTypeDoubleQuotedString || tok.Type.IsKeyword() {
					add(tok.Value)
					if tok.Type.IsKeyword() {
						for word := range strings.FieldsSeq(tok.Value) {
							add(word)
						}
					}
				}
			}
		}
	}
	sorted := make([]string, 0, len(words))
	for word := range words {
		sorted = append(sorted, word)
	}
	sort.Strings(sorted)
	t.Logf("probing %d words in %d dialects; %d corpus tokenizations rejected", len(sorted), len(dialects), rejected)
	for _, d := range dialects {
		t.Run(string(d), func(t *testing.T) {
			effective := d
			if effective == "" {
				effective = keywords.DialectPostgreSQL
			}
			tkz.SetDialect(effective)
			for _, word := range sorted {
				mustQuote := namequote.MustStayQuoted(word, d)
				// Probe the tokenizer's actual keyword table, never Keywords.IsKeyword.
				if tokenizer.IsKeyword(word) && !mustQuote {
					t.Fatalf("tokenizer keyword %q must stay quoted in dialect %q", word, d)
				}
				tokens, err := tkz.TokenizeString(word)
				if len(tokens) > 0 && tokens[len(tokens)-1].Token.Type == models.TokenTypeEOF {
					tokens = tokens[:len(tokens)-1]
				}
				if !mustQuote && (err != nil || len(tokens) != 1 || tokens[0].Token.Type != models.TokenTypeIdentifier || tokens[0].Token.Value != word) {
					t.Fatalf("bare name soundness counterexample: word=%q dialect=%q error=%v tokens=%+v", word, d, err, tokens)
				}
				if err == nil && len(tokens) == 1 && tokens[0].Token.Type.IsKeyword() && !mustQuote {
					t.Fatalf("keyword-typed bare name must stay quoted: word=%q dialect=%q tokens=%+v", word, d, tokens)
				}
			}
		})
	}
}

// TestNormalizeV2Rules pins the normal form, including negative cases where
// the same spelling has a different structural role.
var normalizeV2RuleCases = []struct {
	name, sql, want string
	dialect         keywords.SQLDialect
}{
	{"N1", "select a from t", "SELECT a FROM t", ""},
	{"N1_identifier", "select Foo from t", "SELECT Foo FROM t", ""},
	{"N2", "select t.key, key from t", "SELECT t.key, KEY FROM t", ""},
	{"N2_right", "select key.x, t.KEY from t", "SELECT key.x, t.KEY FROM t", ""},
	{"N3_bare", `SELECT "users"."id"`, `SELECT users.id`, ""},
	{"N3_case", `SELECT "Users", "select", "a""b"`, `SELECT "Users", "select", "a""b"`, ""},
	{"N3_backtick", "SELECT `my-db`.`t`, `select`", "SELECT `my-db`.t, `select`", keywords.DialectMySQL},
	{"N3_backtick_multiline", "SELECT `a\nb` FROM t", "SELECT `a\nb` FROM t", keywords.DialectMySQL},
	{"N3_bracket", "SELECT [p q], [users]", "SELECT [p q], users", keywords.DialectSQLServer},
	{"N3_upper", `SELECT "USERS", "users"`, `SELECT USERS, "users"`, keywords.DialectSnowflake},
	{"N4", "WHERE a = 1 AND b = 'x' LIMIT 10 OFFSET 20", "WHERE a = ? AND b = ? LIMIT ? OFFSET ?", ""},
	{"N4_double_quote_mysql_email", `WHERE email = "john@example.com"`, "WHERE email = ?", keywords.DialectMySQL},
	{"N4_double_quote_mysql_name", `WHERE name = "alice"`, "WHERE name = ?", keywords.DialectMySQL},
	{"N4_double_quote_mariadb", `WHERE name = "alice"`, "WHERE name = ?", keywords.DialectMariaDB},
	{"N4_double_quote_bigquery", `WHERE name = "alice"`, "WHERE name = ?", keywords.DialectBigQuery},
	{"N3_double_quote_default", `WHERE email = "john@example.com" AND name = "alice"`, `WHERE email = "john@example.com" AND name = alice`, ""},
	{"N3_double_quote_postgres", `WHERE email = "john@example.com" AND name = "alice"`, `WHERE email = "john@example.com" AND name = alice`, keywords.DialectPostgreSQL},
	{"N14_double_quote_mysql", `SELECT date "abc"`, "SELECT DATE ?", keywords.DialectMySQL},
	{"N4b_double_quote_mysql", `SELECT a AS "lbl"`, `SELECT a AS "lbl"`, keywords.DialectMySQL},
	{"N9_double_quote_literal_cast", `SELECT "CAST"(a AS item), "XMLFOREST"(a AS id)`, "SELECT ? (a item), ? (a id)", keywords.DialectMySQL},
	{"N4_utility", "SHOW VARIABLES LIKE 'x'; KILL 1234; SET x = 'a'", "SHOW VARIABLES LIKE ?; KILL ?; SET x = ?", ""},
	{"N4_typed", "SELECT DATE '2020-01-01', $$abc$$, $1", "SELECT DATE ?, ?, $1", keywords.DialectPostgreSQL},
	{"N4a", "CREATE TABLE t (a VARCHAR(255), b DECIMAL(10,2))", "CREATE TABLE t(a VARCHAR(255), b DECIMAL(10, 2))", ""},
	{"N4a_cast", "SELECT CAST(x AS varchar(10)), x::DECIMAL(10,2), f(10)", "SELECT CAST(x AS varchar(10)), x::DECIMAL(10, 2), f(?)", ""},
	{"N4a_not_type", "CREATE TABLE t (a INT DEFAULT f(10 + 2))", "CREATE TABLE t(a INT DEFAULT f(? + ?))", ""},
	{"N4b", "SELECT a AS 'lbl'", "SELECT a AS 'lbl'", keywords.DialectMySQL},
	{"N4b_cast", "SELECT CAST('lbl' AS TEXT)", "SELECT CAST(? AS TEXT)", ""},
	{"N5", "b IS NOT NULL AND c IS TRUE AND d = NULL", "b IS NOT NULL AND c IS TRUE AND d = ?", ""},
	{"N5_ddl", "CREATE TABLE t (a INT NOT NULL DEFAULT NULL, b INT NULL)", "CREATE TABLE t(a INT NOT NULL DEFAULT ?, b INT NULL)", ""},
	{"N5_bool", "SELECT TRUE, FALSE, NULL; x IS NOT FALSE", "SELECT ?, ?, ?; x IS NOT FALSE", ""},
	{"N6", "SELECT $1, ?, : name, @p", "SELECT $1, ?, :name, @p", ""},
	{"N6_at_at_default", "SELECT @@version, @@session.sql_mode", "SELECT @@version, @@session.sql_mode", ""},
	{"N6_at_at_mysql", "SELECT @@version, @@session.sql_mode", "SELECT @@version, @@session.sql_mode", keywords.DialectMySQL},
	{"N6_at_at_mariadb", "SELECT @@version, @@session.sql_mode", "SELECT @@version, @@session.sql_mode", keywords.DialectMariaDB},
	{"N6_colon_unquoted_name", `:"a"`, ":a", keywords.DialectGeneric},
	{"N6_colon_oracle_quoted_name", `:"A"(`, ":A (", keywords.DialectOracle},
	{"N6_literal", "SELECT 1, 'x'", "SELECT ?, ?", ""},
	{"N7_in", "x IN (1, 2, 3) AND y IN (?, ?)", "x IN (?) AND y IN (?)", ""},
	{"N7_distinct", "x IN ($1, $2) AND y IN (SELECT 1, 2 FROM u)", "x IN ($1, $2) AND y IN (SELECT ?, ? FROM u)", ""},
	{"N7_values", "VALUES (1,'a'),(2,'b')", "VALUES (?, ?)", ""},
	{"N7_rows", "VALUES ($1,1),($2,2)", "VALUES ($1, ?), ($2, ?)", ""},
	{"N8", "SELECT * FROM t INNER JOIN u LEFT OUTER JOIN v", "SELECT * FROM t JOIN u LEFT JOIN v", ""},
	{"N8_cross", "SELECT * FROM t CROSS JOIN u RIGHT JOIN v", "SELECT * FROM t CROSS JOIN u RIGHT JOIN v", ""},
	{"N8_inner_outer", "INNER OUTER JOIN", "INNER OUTER JOIN", keywords.DialectSQLServer},
	{"N8_bare_outer", "OUTER JOIN", "OUTER JOIN", keywords.DialectSQLServer},
	{"N8_outer_prefixes", "LEFT OUTER JOIN t RIGHT OUTER JOIN u FULL OUTER JOIN v", "LEFT JOIN t RIGHT JOIN u FULL JOIN v", keywords.DialectSQLServer},
	{"N8_outer_discard", "LEFT OUTER ASC JOIN", "LEFT JOIN", keywords.DialectSQLServer},
	{"N8_outer_inner", "LEFT OUTER INNER JOIN", "LEFT JOIN", keywords.DialectSQLServer},
	{"N8_outer_dotted", "t.left OUTER JOIN", "t.left OUTER JOIN", keywords.DialectSQLServer},
	{"N8_outer_alias", "LEFT AS OUTER JOIN", "LEFT AS OUTER JOIN", keywords.DialectSQLServer},
	{"N9", "SELECT a AS x FROM t AS tt", "SELECT a x FROM t tt", ""},
	{"N9_cte", "WITH c AS (SELECT 1) SELECT * FROM c", "WITH c AS (SELECT ?) SELECT * FROM c", ""},
	{"N9_ddl", "CREATE SEQUENCE s AS bigint", "CREATE SEQUENCE s AS bigint", ""},
	{"N9_with_expr", "WITH 1 AS x SELECT x", "WITH ? AS x SELECT x", keywords.DialectClickHouse},
	{"N10", "SELECT a FROM t ORDER BY a ASC, b DESC", "SELECT a FROM t ORDER BY a, b DESC", ""},
	{"N10_dotted", "SELECT t.asc, t.ASC, asc.x FROM t ORDER BY t.asc ASC", "SELECT t.asc, t.ASC, asc.x FROM t ORDER BY t.asc", ""},
	{"N10_identifier", "SELECT \"asc\" FROM t", "SELECT \"asc\" FROM t", ""},
	{"N11", "SELECT ALL a FROM t UNION ALL SELECT b FROM u", "SELECT a FROM t UNION ALL SELECT b FROM u", ""},
	{"N11_distinct", "SELECT DISTINCT a FROM t", "SELECT DISTINCT a FROM t", ""},
	{"N11_union_all_comments", "select 1 union/* c */all-- c\nselect 2", "SELECT ? UNION ALL SELECT ?", ""},
	{"N11_union_all_lower", "select 1 union all select 2", "SELECT ? UNION ALL SELECT ?", ""},
	{"N11_dotted_all", "select t.all, all.x from t", "SELECT t.all, all.x FROM t", ""},
	{"N11_after_discard", "SELECT ASC ALL ALL a FROM t", "SELECT a FROM t", ""},
	{"N12", "INSERT t VALUES (1); MERGE t AS tgt", "INSERT INTO t VALUES (?); MERGE INTO t tgt", ""},
	{"N12_into", "INSERT INTO t VALUES (1)", "INSERT INTO t VALUES (?)", ""},
	{"N12_after_discard", "INSERT ASC t VALUES (1); MERGE ASC u AS target", "INSERT INTO t VALUES (?); MERGE INTO u AS TARGET", ""},
	{"N12_dotted", "SELECT t.insert foo, t.merge bar FROM t", "SELECT t.insert foo, t.merge bar FROM t", ""},
	{"N13", "SELECT a != 1, b == 2", "SELECT a <> ?, b = ?", ""},
	{"N13_other", "SELECT a <= 1, b >= 2", "SELECT a <= ?, b >= ?", ""},
	{"N14", "SELECT date '2020-01-01', _utf8 'abc'", "SELECT DATE ?, _UTF8 ?", ""},
	{"N14_name", "SELECT date, foo FROM t", "SELECT date, foo FROM t", ""},
	{"N15", "SELECT count (x), a = - 1, - -1", "SELECT COUNT(x), a = -?, - -?", ""},
	{"N15_boolean", "SELECT - TRUE, + FALSE, - NULL", "SELECT -?, +?, -?", ""},
	{"N15_placeholder_binary", "SELECT ? + 1, $1 - 2, (1) + 3, a[1] - 4", "SELECT ? + ?, $1 - ?, (?) + ?, a [?] - ?", ""},
	{"N15_named_unary", "SELECT - :name, + :other", "SELECT -:name, +:other", ""},
	{"N15_binary", "SELECT a - 1, x::int, t.x", "SELECT a - ?, x::int, t.x", ""},
	{"N15_after_discard", "SELECT x ASC - 1", "SELECT x - ?", ""},
	{"N16", ";;SELECT 1; SELECT 2;;", "SELECT ?; SELECT ?", ""},
	{"N16_single", "SELECT 1", "SELECT ?", ""},
	{"N17", "SELECT a ->> 'x'", "SELECT a ->> ?", ""},
	{"N17_brackets", "SELECT a[1]", "SELECT a [?]", ""},
	{"N3_backtick_escape", "SELECT `a``b`", "SELECT `a``b`", keywords.DialectMySQL},
	{"N3_bracket_escape", "SELECT [a]]b]", "SELECT [a]]b]", keywords.DialectSQLServer},
	{"N3_oracle", `SELECT "USERS", "users"`, `SELECT USERS, "users"`, keywords.DialectOracle},
	{"N4_strings", "SELECT N'abc', E'abc', X'AB', B'01', U&'abc', '''abc'''", "SELECT ?, ?, ?, ?, ?, ?", ""},
	{"N4a_standalone", "VARCHAR(255)", "VARCHAR(?)", ""},
	{"N5_unknown", "SELECT a IS unknown, b IS NOT unknown, unknown", "SELECT a IS unknown, b IS NOT unknown, unknown", ""},
	{"N7_with", "x IN (WITH c AS (SELECT 1, 2) SELECT * FROM c)", "x IN (WITH c AS (SELECT ?, ?) SELECT * FROM c)", ""},
	{"N7_table", "x IN (TABLE u)", "x IN (TABLE u)", ""},
	{"N7_values_query", "x IN (VALUES (1, 2), (3, 4))", "x IN (VALUES (?, ?))", ""},
	{"N7_nested", "x IN ((1, 2), (3, 4), ($1, $2))", "x IN ((?, ?), ($1, $2))", ""},
	{"N7_row_interruption", "VALUES (1), foo, (2)", "VALUES (?), foo, (?)", ""},
	{"N9_xmlattributes", "SELECT XMLATTRIBUTES(employee_id AS id, 'label' AS title)", "SELECT XMLATTRIBUTES(employee_id AS id, ? AS title)", keywords.DialectOracle},
	{"N9_xmlforest", "SELECT XMLFOREST(employee_id AS id)", "SELECT XMLFOREST(employee_id AS id)", keywords.DialectOracle},
	{"N9_xml_nested_alias", "SELECT XMLFOREST(f(employee_id AS id) AS title) AS result", "SELECT XMLFOREST(f(employee_id id) AS title) result", keywords.DialectOracle},
	{"N9_xml_quoted", `SELECT "XMLATTRIBUTES"(employee_id AS id), "XMLFOREST"(employee_id AS id), "CAST"(a AS item)`, `SELECT "XMLATTRIBUTES"(employee_id id), "XMLFOREST"(employee_id id), "CAST"(a item)`, ""},
	{"N9_try_cast", "SELECT try_cast(x AS varchar(10)), safe_cast(x AS decimal(10,2))", "SELECT try_cast(x AS varchar(10)), safe_cast(x AS decimal(10, 2))", ""},
	{"N9_after_discard", "SELECT a AS ASC x, b AS AS y", "SELECT a x, b y", ""},
	{"N9_pending_kept", "SELECT a AS ASC 'lbl'; AS", "SELECT a AS ?; AS", ""},
	{"N15_pending_target", "SELECT - ASC 1, + AS x", "SELECT -?, +x", ""},
	{"N15_pending_colon", "SELECT - : ASC name, + : AS name", "SELECT -:name, +:name", ""},
	{"N12_delimited", `INSERT "my table" VALUES (1)`, `INSERT INTO "my table" VALUES (?)`, ""},
	{"N15_colon_guard", "SELECT a : ::int", "SELECT a : ::int", ""},
	{"mysql_comment", "SELECT 1 # x\n FROM t", "SELECT ? FROM t", keywords.DialectMySQL},
}

func TestNormalizeV2Rules(t *testing.T) {
	for _, tc := range normalizeV2RuleCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := fingerprint.NormalizeWithOptions(tc.sql, fingerprint.Options{Dialect: tc.dialect})
			if err != nil || got != tc.want {
				t.Fatalf("Normalize(%q)=%q, %v; want %q", tc.sql, got, err, tc.want)
			}
			again, err := fingerprint.NormalizeWithOptions(got, fingerprint.Options{Dialect: tc.dialect})
			if err != nil || again != got {
				t.Errorf("normal form is not idempotent: %q -> %q, %v", got, again, err)
			}
		})
	}
	for _, dialect := range append([]keywords.SQLDialect{""}, keywords.AllDialects()...) {
		for _, tc := range []struct{ sql, want string }{
			{": a", ":a"},
			{":A(", ":A ("},
			{": a 'x'", ":a ?"},
			{"SELECT - : ASC a, + : AS b", "SELECT -:a, +:b"},
			{"CREATE TABLE t (x :a(10))", "CREATE TABLE t(x :a (?))"},
		} {
			t.Run("N6_colon_bind/"+string(dialect)+"/"+tc.sql, func(t *testing.T) {
				opts := fingerprint.Options{Dialect: dialect}
				got, err := fingerprint.NormalizeWithOptions(tc.sql, opts)
				if err != nil || got != tc.want {
					t.Fatalf("Normalize(%q)=%q, %v; want %q", tc.sql, got, err, tc.want)
				}
				again, err := fingerprint.NormalizeWithOptions(got, opts)
				if err != nil || again != got {
					t.Errorf("normal form is not idempotent: %q -> %q, %v", got, again, err)
				}
			})
		}
	}
}

// Deep frames must retain the same AS and type-modifier rules as shallow frames.
func TestNormalizeV2DeepFrames(t *testing.T) {
	for _, depth := range []int{33, 34, 65} {
		for _, tc := range []struct{ sql, want string }{
			{"CAST(a AS varchar(10))", "CAST(a AS varchar(10))"},
			{"XMLATTRIBUTES(a AS id)", "XMLATTRIBUTES(a AS id)"},
			{"XMLFOREST(f(a AS id) AS title)", "XMLFOREST(f(a id) AS title)"},
			{`"CAST"(a AS item)`, `"CAST"(a item)`},
		} {
			prefix, suffix := "SELECT "+strings.Repeat("(", depth), strings.Repeat(")", depth)
			sql, want := prefix+tc.sql+suffix, prefix+tc.want+suffix
			got, err := fingerprint.Normalize(sql)
			if err != nil || got != want {
				t.Fatalf("depth %d: Normalize(%q)=%q, %v; want %q", depth, sql, got, err, want)
			}
			again, err := fingerprint.Normalize(got)
			if err != nil || again != got {
				t.Fatalf("depth %d: normal form is not idempotent: %q -> %q, %v", depth, got, again, err)
			}
		}
	}
}

func TestNormalizeV2PooledDialectReset(t *testing.T) {
	for i := range 200 {
		for _, tc := range []struct {
			dialect keywords.SQLDialect
			want    string
		}{
			{keywords.DialectMySQL, "?"},
			{"", `"Users"`},
			{keywords.DialectMariaDB, "?"},
			{keywords.DialectPostgreSQL, `"Users"`},
			{keywords.DialectBigQuery, "?"},
		} {
			got, err := fingerprint.NormalizeWithOptions(`"Users"`, fingerprint.Options{Dialect: tc.dialect})
			if err != nil || got != tc.want {
				t.Fatalf("iteration %d dialect %q: got %q, %v; want %q", i, tc.dialect, got, err, tc.want)
			}
		}
	}
}

// TestBigQueryFingerprintKeepsLegacyTokenView pins v2 fingerprints of BigQuery
// input byte for byte: the tokenizer reads BigQuery's own strings and
// comments, but stored fingerprints were computed from the older token view
// (r and b are words before a string, # is not a comment), and must not move.
func TestBigQueryFingerprintKeepsLegacyTokenView(t *testing.T) {
	for _, tt := range []struct{ sql, want string }{
		{`SELECT r'a\d', b'x' FROM t -- c`, `SELECT R ?, B ? FROM t`},
		{"SELECT 1 # hi\nFROM t", `SELECT ? # hi FROM t`},
		{`SELECT "x" FROM t WHERE a = ?`, `SELECT ? FROM t WHERE a = ?`},
		{"SELECT '''a\\nb''' FROM t", `SELECT ? FROM t`},
	} {
		got, err := fingerprint.NormalizeWithOptions(tt.sql, fingerprint.Options{Dialect: keywords.DialectBigQuery})
		if err != nil {
			t.Errorf("%q: %v", tt.sql, err)
			continue
		}
		if got != tt.want {
			t.Errorf("Normalize(%q) = %q, want %q", tt.sql, got, tt.want)
		}
	}
	// The flag must not leak out of the pool into the next tokenizer.
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectBigQuery)
	toks, err := tkz.Tokenize([]byte("SELECT 1 # c\n, 2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range toks {
		if tok.Token.Value == "#" {
			t.Fatalf("a pooled tokenizer kept the legacy BigQuery lexing: %v", toks)
		}
	}
}

// TestNormalizeV2DecodedNames covers names whose token value is not their
// source text and grew while decoding. The SQL Server tokenizer reads
// @@N'...' as one name whose value is the decoded string, and decoding turns
// each invalid UTF-8 byte into U+FFFD (three bytes). Such a value cannot be
// written bare: the tokenizer rejects U+FFFD outside quotes. Like every other
// delimited name with invalid bytes ("\xb2" in PostgreSQL, `\xb2` in SQL
// Server), it keeps delimiters, so the normal form is a fixed point. Values
// that did not grow kept their delimiters already and must not change.
func TestNormalizeV2DecodedNames(t *testing.T) {
	// The rule relies on this: no dialect reads U+FFFD or an invalid byte
	// as part of a bare name.
	for _, d := range append([]keywords.SQLDialect{""}, keywords.AllDialects()...) {
		for _, sql := range []string{"SELECT a\uFFFD FROM t", "SELECT \uFFFDa FROM t", "SELECT a\xb2 FROM t", "SELECT @@a\uFFFD"} {
			if n, err := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Dialect: d}); err == nil {
				t.Errorf("%q: %q normalized to %q, want a tokenizer error", d, sql, n)
			}
		}
	}
	opts := fingerprint.Options{Dialect: keywords.DialectSQLServer}
	for _, tt := range []struct{ sql, want string }{
		// Fuzz regression (testdata/fuzz/FuzzNormalizeV2/e3ed274211377eb2).
		{"@@N'\xb2\xe8'", "`@@��`"},
		// The value is exactly as long as its source text.
		{"@@N'''\xb2\xb2'", "`@@'��`"},
		{"@@N'\xb2\xb2\xb2'", "`@@���`"},
		{"SELECT @@N'\xb2\xe8' FROM t", "SELECT `@@��` FROM t"},
		// Unchanged: these kept their delimiters before.
		{"@@N'\xb2'", "`@@�`"},
		{"@@N'ab'", "`@@ab`"},
		{"SELECT @@version, `\xb2` FROM t", "SELECT @@version, `\xb2` FROM t"},
	} {
		got, err := fingerprint.NormalizeWithOptions(tt.sql, opts)
		if err != nil {
			t.Errorf("Normalize(%q): %v", tt.sql, err)
			continue
		}
		if got != tt.want {
			t.Errorf("Normalize(%q) = %q, want %q", tt.sql, got, tt.want)
		}
		for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeFolded} {
			o := opts
			o.Mode = mode
			first, err := fingerprint.NormalizeWithOptions(tt.sql, o)
			if err != nil {
				t.Errorf("mode %v Normalize(%q): %v", mode, tt.sql, err)
				continue
			}
			if again, err := fingerprint.NormalizeWithOptions(first, o); err != nil || again != first {
				t.Errorf("mode %v: normal form %q of %q is not a fixed point: %q, %v", mode, first, tt.sql, again, err)
			}
		}
	}
	// ASCII input skips the decoded-name pass: there a name holds U+FFFD
	// only through an escape, which is longer than its value, so the name
	// keeps its delimiters without the pass.
	for _, d := range append([]keywords.SQLDialect{""}, keywords.AllDialects()...) {
		for _, sql := range []string{`SELECT U&"\FFFD" FROM t`, `SELECT U&"a\FFFDb" FROM t`, `SELECT U&"\+00FFFD" FROM t`, `SELECT "�" FROM t`} {
			for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeFolded} {
				o := fingerprint.Options{Mode: mode, Dialect: d}
				first, err := fingerprint.NormalizeWithOptions(sql, o)
				if err != nil {
					continue
				}
				if again, err := fingerprint.NormalizeWithOptions(first, o); err != nil || again != first {
					t.Errorf("%q mode %v: normal form %q of %q is not a fixed point: %q, %v", d, mode, first, sql, again, err)
				}
			}
		}
	}
}

// TestNormalizeV2SQLServerAtAtWord covers @@ written before a word. The
// normal form joins @@ to the next token, and SQL Server reads @@ joined to
// a word as one name (@@IS is a global variable name like @@VERSION), so
// the token after it is spaced as after that name: SELECT @@ IS (1) is
// written SELECT @@IS(1), which reads back as the same normal form. Fuzz
// regression testdata/fuzz/FuzzNormalizeV2/879d6b4c45fb1890. Forms that
// were fixed points keep their normal form.
func TestNormalizeV2SQLServerAtAtWord(t *testing.T) {
	for _, tt := range []struct {
		d         keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectSQLServer, "@@ IS (A00", "@@IS(A00"},
		{keywords.DialectSQLServer, "SELECT @@ is (1)", "SELECT @@IS(?)"},
		{keywords.DialectSQLServer, "SELECT @@ FROM (1)", "SELECT @@FROM(?)"},
		// A sign that starts an operand is joined to the name.
		{keywords.DialectSQLServer, "@ + @@ A0", "@ +@@A0"},
		{keywords.DialectSQLServer, "SELECT - @@ ASC a", "SELECT -@@a"},
		{keywords.DialectSQLServer, "SELECT - @@ AS a", "SELECT -@@a"},
		{keywords.DialectSQLServer, "SELECT a - @@ b", "SELECT a - @@b"},
		{keywords.DialectSQLServer, "SELECT - @@ 1", "SELECT - @@?"},
		{keywords.DialectMySQL, "SELECT - @@ a", "SELECT - @@a"},
		// Unchanged: already fixed points.
		{keywords.DialectSQLServer, "SELECT @@ version", "SELECT @@version"},
		{keywords.DialectSQLServer, "SELECT @@version, @@ROWCOUNT FROM t", "SELECT @@version, @@ROWCOUNT FROM t"},
		{keywords.DialectSQLServer, "SELECT @@ 1 (2)", "SELECT @@? (?)"},
		{keywords.DialectSQLServer, "SELECT @@ [x] (2)", "SELECT @@x(?)"},
		// Elsewhere @@ is an operator and the word stays a keyword.
		{keywords.DialectPostgreSQL, "SELECT a @@ IS (1)", "SELECT a @@IS (?)"},
	} {
		opts := fingerprint.Options{Dialect: tt.d}
		got, err := fingerprint.NormalizeWithOptions(tt.sql, opts)
		if err != nil {
			t.Errorf("%s Normalize(%q): %v", tt.d, tt.sql, err)
			continue
		}
		if got != tt.want {
			t.Errorf("%s Normalize(%q) = %q, want %q", tt.d, tt.sql, got, tt.want)
		}
		for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeFolded} {
			o := opts
			o.Mode = mode
			first, err := fingerprint.NormalizeWithOptions(tt.sql, o)
			if err != nil {
				t.Errorf("mode %v Normalize(%q): %v", mode, tt.sql, err)
				continue
			}
			if again, err := fingerprint.NormalizeWithOptions(first, o); err != nil || again != first {
				t.Errorf("%s mode %v: normal form %q of %q is not a fixed point: %q, %v", tt.d, mode, first, tt.sql, again, err)
			}
		}
	}
}

// TestNormalizeV2SQLServerAtAtSpacing checks that whitespace and comments
// around @@ do not reach the fingerprint: - @@ name has one normal form
// however it is laid out, and the binary minus keeps its own.
func TestNormalizeV2SQLServerAtAtSpacing(t *testing.T) {
	for _, group := range []struct {
		want string
		sqls []string
	}{
		{"SELECT -@@a", []string{
			"SELECT -@@a", "SELECT - @@ a", "SELECT -\t@@\ta", "SELECT -\r\n@@\r\na",
			"SELECT -/*c*/@@/*c*/a", "SELECT - @@ /* c */ a", "SELECT -@@/**/a", "SELECT - --c\n @@ --c\n a",
			"SELECT - @@ /*c*/ [a]", "SELECT - @@ /*c*/ ASC a",
		}},
		{"SELECT b - @@a", []string{"SELECT b - @@a", "SELECT b-/*c*/@@/*c*/a", "SELECT b - --c\n @@ --c\n a"}},
		// Not a name: @@ stays an operator, and so does its space.
		{"SELECT - @@?", []string{"SELECT - @@ 1", "SELECT -/*c*/@@/*c*/1", "SELECT - @@ --c\n N'x'"}},
		{"SELECT - @@[a b]", []string{"SELECT - @@ [a b]", "SELECT -/*c*/@@/*c*/[a b]"}},
		// The sign of one statement does not reach the next.
		{"SELECT - @@; a", []string{"SELECT - @@; a", "SELECT - @@ /*c*/; /*c*/ a"}},
	} {
		for _, sql := range group.sqls {
			for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeFolded} {
				o := fingerprint.Options{Mode: mode, Dialect: keywords.DialectSQLServer}
				got, err := fingerprint.NormalizeWithOptions(sql, o)
				if err != nil || got != group.want {
					t.Errorf("mode %v Normalize(%q) = %q, %v, want %q", mode, sql, got, err, group.want)
					continue
				}
				if again, err := fingerprint.NormalizeWithOptions(got, o); err != nil || again != got {
					t.Errorf("mode %v: normal form %q of %q is not a fixed point: %q, %v", mode, got, sql, again, err)
				}
			}
		}
	}
}

// TestNormalizeV2QuotedCastNames covers a delimited name that spells a
// function whose AS operand is a type or a name (CAST, XMLATTRIBUTES, ...).
// Where the normal form drops its quotes, it is read back as that function,
// so it is normalized as one: "XMLATTRIBUTES"(AS 'x') is written
// XMLATTRIBUTES(AS ?), a fixed point. Fuzz regression
// testdata/fuzz/FuzzNormalizeV2/b39dcc897b664448. A name that keeps its
// quotes is not the function, and inputs whose normal form was a fixed point
// keep it.
func TestNormalizeV2QuotedCastNames(t *testing.T) {
	for _, tt := range []struct {
		d         keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectSQLServer, `"XMLATTRIBUTES"(AS''`, "XMLATTRIBUTES(AS ?"},
		{keywords.DialectSQLite, `SELECT "xmlforest"(a AS 'b') FROM t`, "SELECT xmlforest(a AS ?) FROM t"},
		{keywords.DialectSQLite, `SELECT xmlforest(a AS 'b') FROM t`, "SELECT xmlforest(a AS ?) FROM t"},
		// Unchanged: already fixed points.
		{keywords.DialectPostgreSQL, `SELECT "XMLFOREST"(a AS 'b') FROM t`, `SELECT "XMLFOREST"(a AS 'b') FROM t`},
		{keywords.DialectSQLite, `SELECT "CAST"(a AS 'b') FROM t`, `SELECT "CAST"(a AS 'b') FROM t`},
		{keywords.DialectSQLite, `SELECT "xmlforest"(a) FROM t`, "SELECT xmlforest(a) FROM t"},
	} {
		opts := fingerprint.Options{Dialect: tt.d}
		got, err := fingerprint.NormalizeWithOptions(tt.sql, opts)
		if err != nil {
			t.Errorf("%s Normalize(%q): %v", tt.d, tt.sql, err)
			continue
		}
		if got != tt.want {
			t.Errorf("%s Normalize(%q) = %q, want %q", tt.d, tt.sql, got, tt.want)
		}
		if again, err := fingerprint.NormalizeWithOptions(got, opts); err != nil || again != got {
			t.Errorf("%s: normal form %q of %q is not a fixed point: %q, %v", tt.d, got, tt.sql, again, err)
		}
	}
}
