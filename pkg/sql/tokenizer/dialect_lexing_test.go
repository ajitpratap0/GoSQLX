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

package tokenizer

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// lexValues tokenizes sql in dialect and returns the token values without the
// trailing EOF, joined by a space.
func lexValues(t *testing.T, d keywords.SQLDialect, sql string) (string, *Tokenizer) {
	t.Helper()
	tkz, err := NewWithDialect(d)
	if err != nil {
		t.Fatalf("NewWithDialect(%s): %v", d, err)
	}
	toks, err := tkz.TokenizeString(sql)
	if err != nil {
		t.Fatalf("%s: tokenize %q: %v", d, sql, err)
	}
	var vals []string
	for _, tok := range toks {
		if tok.Token.Type == models.TokenTypeEOF {
			continue
		}
		vals = append(vals, tok.Token.Value)
	}
	return strings.Join(vals, " "), tkz
}

// TestMySQLDoubleDashNeedsWhitespace: "--" opens a comment in MySQL and
// MariaDB only before whitespace, a control character or the end of input.
func TestMySQLDoubleDashNeedsWhitespace(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		cases := []struct {
			sql      string
			want     string
			comments int
		}{
			{"SELECT 10--5", "SELECT 10 - - 5", 0},
			{"SELECT 7 --2", "SELECT 7 - - 2", 0},
			{"SELECT 1 --1", "SELECT 1 - - 1", 0},
			{"b = --1", "b = - - 1", 0},
			{"SELECT 1 -- note", "SELECT 1", 1},
			{"SELECT 1 --\tnote", "SELECT 1", 1},
			{"SELECT 1 --\nFROM t", "SELECT 1 FROM t", 1},
			{"SELECT 1 --", "SELECT 1", 1},
			{"SELECT 1 --\x01x", "SELECT 1", 1},
			{"SELECT 1 ---x", "SELECT 1 - - - x", 0},
			{"SELECT 1 ---", "SELECT 1 -", 1},
		}
		for _, c := range cases {
			got, tkz := lexValues(t, d, c.sql)
			if got != c.want || len(tkz.Comments) != c.comments {
				t.Errorf("%s %q: tokens %q (want %q), %d comments (want %d)", d, c.sql, got, c.want, len(tkz.Comments), c.comments)
			}
		}
	}
	// Every other dialect keeps "--" as a comment opener whatever follows.
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectGeneric} {
		got, tkz := lexValues(t, d, "SELECT 10--5")
		if got != "SELECT 10" || len(tkz.Comments) != 1 {
			t.Errorf("%s: tokens %q, %d comments", d, got, len(tkz.Comments))
		}
	}
}

// TestExecutableComments: MySQL/MariaDB executable comments are lexed as their
// content, unless the tokenizer is told to keep them as comments.
func TestExecutableComments(t *testing.T) {
	cases := []struct {
		d    keywords.SQLDialect
		sql  string
		want string
	}{
		{keywords.DialectMySQL, "/*!50503 SET NAMES utf8mb4 */", "SET NAMES utf8mb4"},
		{keywords.DialectMySQL, "/*!SET NAMES utf8mb4 */;", "SET NAMES utf8mb4 ;"},
		{keywords.DialectMySQL, "SELECT /*!50000 SQL_NO_CACHE */ a FROM t", "SELECT SQL_NO_CACHE a FROM t"},
		{keywords.DialectMySQL, "SELECT /*!100100 a */ FROM t", "SELECT a FROM t"},
		{keywords.DialectMySQL, "SELECT /*!12 1 */ , 2", "SELECT 12 1 , 2"},
		{keywords.DialectMySQL, "SELECT /*!1234 1 */", "SELECT 1234 1"},
		{keywords.DialectMariaDB, "/*M!100100 SET x = 1 */", "SET x = 1"},
		{keywords.DialectMariaDB, "/*!40101 SET x = 1 */", "SET x = 1"},
		{keywords.DialectMySQL, "SELECT '*/' /*!50000 , 1 */", "SELECT */ , 1"},
	}
	for _, c := range cases {
		got, tkz := lexValues(t, c.d, c.sql)
		if got != c.want {
			t.Errorf("%s %q: tokens %q, want %q", c.d, c.sql, got, c.want)
		}
		if len(tkz.ExecutableComments) != 1 || len(tkz.Comments) != 0 {
			t.Errorf("%s %q: %d executable comments, %d comments", c.d, c.sql, len(tkz.ExecutableComments), len(tkz.Comments))
		}
	}

	// MariaDB's /*M! is an ordinary comment in MySQL, and /*! one outside the
	// MySQL family.
	for _, c := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{keywords.DialectMySQL, "SELECT 1 /*M!100100 , 2 */"},
		// A version newer than any server is never executed.
		{keywords.DialectMySQL, "SELECT 1 /*!99999 FROM nonexist */"},
		{keywords.DialectMariaDB, "SELECT 1 /*M!999999 FROM nonexist */"},
		{keywords.DialectMySQL, "SELECT 1 /*!999999 FROM nonexist */"},
		{keywords.DialectPostgreSQL, "SELECT 1 /*!50000 , 2 */"},
		{keywords.DialectSQLServer, "SELECT 1 /*!50000 , 2 */"},
	} {
		got, tkz := lexValues(t, c.d, c.sql)
		if got != "SELECT 1" || len(tkz.Comments) != 1 || len(tkz.ExecutableComments) != 0 {
			t.Errorf("%s %q: tokens %q, %d comments", c.d, c.sql, got, len(tkz.Comments))
		}
	}

	// KeepExecutableComments restores comment behaviour.
	tkz, err := NewWithDialect(keywords.DialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	tkz.KeepExecutableComments(true)
	toks, err := tkz.TokenizeString("SELECT /*!50000 SQL_NO_CACHE */ a")
	if err != nil {
		t.Fatal(err)
	}
	if countNonEOF(toks) != 2 || len(tkz.Comments) != 1 || tkz.Comments[0].Text != "/*!50000 SQL_NO_CACHE */" {
		t.Errorf("keep mode: %d tokens, comments %v", countNonEOF(toks), tkz.Comments)
	}

	// An unterminated executable comment is an error, like any block comment.
	tkz, _ = NewWithDialect(keywords.DialectMySQL)
	if _, err := tkz.TokenizeString("SELECT /*!50000 a FROM t"); err == nil {
		t.Error("unterminated executable comment: want error")
	}
	if _, err := tkz.TokenizeString("/*!50000 a"); err == nil {
		t.Error("unterminated executable comment at start: want error")
	}
}

// TestExecutableCommentState: the pool does not leak the keep setting or an
// open executable comment to the next user.
func TestExecutableCommentState(t *testing.T) {
	tkz := GetTokenizer()
	tkz.SetDialect(keywords.DialectMySQL)
	tkz.KeepExecutableComments(true)
	PutTokenizer(tkz)
	tkz = GetTokenizer()
	defer PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectMySQL)
	toks, err := tkz.TokenizeString("/*!50000 SELECT 1 */")
	if err != nil {
		t.Fatal(err)
	}
	if n := countNonEOF(toks); n != 2 {
		t.Errorf("got %d tokens, want 2 (keep flag leaked from the pool)", n)
	}
	if _, err := tkz.TokenizeString("/*!50000 SELECT"); err == nil {
		t.Fatal("want unterminated error")
	}
	if toks, err = tkz.TokenizeString("SELECT 1 */"); err != nil || countNonEOF(toks) != 4 {
		t.Errorf("state after an unterminated executable comment leaked: %d tokens, err %v", countNonEOF(toks), err)
	}
}

// TestNestedBlockComments: PostgreSQL and SQL Server nest them, others do not.
func TestNestedBlockComments(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSQLServer} {
		got, tkz := lexValues(t, d, "SELECT 1 /* a /* b */ c */ , 2")
		if got != "SELECT 1 , 2" || len(tkz.Comments) != 1 || tkz.Comments[0].Text != "/* a /* b */ c */" {
			t.Errorf("%s: tokens %q, comments %v", d, got, tkz.Comments)
		}
		tkz, _ = NewWithDialect(d)
		if _, err := tkz.TokenizeString("SELECT 1 /* a /* b */"); err == nil {
			t.Errorf("%s: comment closed only once must be unterminated", d)
		}
		// "/*/" does not close a comment that "/*" just opened.
		if got, _ := lexValues(t, d, "SELECT /*/ x */ 1"); got != "SELECT 1" {
			t.Errorf("%s: /*/ handling: %q", d, got)
		}
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectOracle, keywords.DialectGeneric} {
		got, _ := lexValues(t, d, "SELECT 1 /* a /* b */ , 2")
		if got != "SELECT 1 , 2" {
			t.Errorf("%s: comments must not nest: %q", d, got)
		}
	}
}

// TestMySQLUserVariables: quoted and dotted user variable names.
func TestMySQLUserVariables(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		for _, v := range []string{"@`weird var`", "@'q'", `@"dq"`, "@a.b", "@a.b.c", "@`a``b`", "@'it''s'", `@'a\'b'`, "@plain"} {
			toks, err := lexOne(d, "SELECT "+v)
			if err != nil {
				t.Errorf("%s %s: %v", d, v, err)
				continue
			}
			if len(toks) != 3 || toks[1].Token.Type != models.TokenTypePlaceholder || toks[1].Token.Value != v {
				t.Errorf("%s %s: tokens %+v", d, v, toks)
			}
		}
		// A trailing dot is not part of the name.
		got, _ := lexValues(t, d, "SELECT @a. b")
		if got != "SELECT @a . b" {
			t.Errorf("%s: trailing dot: %q", d, got)
		}
		if _, err := lexOne(d, "SELECT @`open"); err == nil {
			t.Errorf("%s: unterminated quoted variable: want error", d)
		}
	}
	// Other dialects read '@' then a quoted name as two tokens, as before.
	got, _ := lexValues(t, keywords.DialectSQLServer, "SELECT @a.b")
	if got != "SELECT @a . b" {
		t.Errorf("sqlserver @a.b: %q", got)
	}
}

func countNonEOF(toks []models.TokenWithSpan) int {
	n := 0
	for _, tok := range toks {
		if tok.Token.Type != models.TokenTypeEOF {
			n++
		}
	}
	return n
}

func lexOne(d keywords.SQLDialect, sql string) ([]models.TokenWithSpan, error) {
	tkz, err := NewWithDialect(d)
	if err != nil {
		return nil, err
	}
	return tkz.TokenizeString(sql)
}

// TestDialectOperators: the operators each dialect reads as one token.
func TestDialectOperators(t *testing.T) {
	cases := []struct {
		d    keywords.SQLDialect
		sql  string
		want string
	}{
		{keywords.DialectPostgreSQL, "a @? b", "a @? b"},
		{keywords.DialectPostgreSQL, "a <#> b", "a <#> b"},
		{keywords.DialectPostgreSQL, "a !~~ b", "a !~~ b"},
		{keywords.DialectPostgreSQL, "a !~~* b", "a !~~* b"},
		{keywords.DialectPostgreSQL, "a <<= b", "a <<= b"},
		{keywords.DialectPostgreSQL, "a >>= b", "a >>= b"},
		{keywords.DialectPostgreSQL, "a !~ b", "a !~ b"},
		{keywords.DialectPostgreSQL, "a !~* b", "a !~* b"},
		{keywords.DialectPostgreSQL, "a << b >> c", "a << b >> c"},
		{keywords.DialectSQLServer, "a !< b", "a >= b"},
		{keywords.DialectSQLServer, "a !> b", "a <= b"},
		{keywords.DialectOracle, "a ^= b", "a != b"},
		// Elsewhere the characters keep their old reading.
		{keywords.DialectMySQL, "a @? b", "a @ ? b"},
		{keywords.DialectGeneric, "a <<= b", "a << = b"},
		{keywords.DialectMySQL, "a !< b", "a ! < b"},
		{keywords.DialectPostgreSQL, "a ^= b", "a ^ = b"},
	}
	for _, c := range cases {
		toks, err := lexOne(c.d, c.sql)
		if err != nil {
			t.Errorf("%s %q: %v", c.d, c.sql, err)
			continue
		}
		var vals []string
		for _, tok := range toks[:len(toks)-1] {
			vals = append(vals, tok.Token.Value)
		}
		if got := strings.Join(vals, " "); got != c.want {
			t.Errorf("%s %q: tokens %q, want %q", c.d, c.sql, got, c.want)
		}
	}
	// Multi-character operators are single tokens with spans covering the
	// source text.
	toks, _ := lexOne(keywords.DialectPostgreSQL, "a @? b")
	if toks[1].Token.Type != models.TokenTypeCustomBinaryOperator || toks[1].End.Column-toks[1].Start.Column != 2 {
		t.Errorf("@? token: %+v", toks[1])
	}
	toks, _ = lexOne(keywords.DialectSQLServer, "a !< b")
	if toks[1].Token.Type != models.TokenTypeGtEq || toks[1].End.Column-toks[1].Start.Column != 2 {
		t.Errorf("!< token: %+v", toks[1])
	}
}

// TestOracleQuotedBindsAndNationalAltQuote: :"name" binds and nq'[..]'.
func TestOracleQuotedBindsAndNationalAltQuote(t *testing.T) {
	toks, err := lexOne(keywords.DialectOracle, `SELECT :"My Bind", :"a""b" FROM dual`)
	if err != nil {
		t.Fatal(err)
	}
	if toks[1].Token.Type != models.TokenTypePlaceholder || toks[1].Token.Value != `:"My Bind"` ||
		toks[3].Token.Value != `:"a""b"` {
		t.Errorf("quoted binds: %+v", toks)
	}
	if _, err := lexOne(keywords.DialectOracle, `SELECT :"open`); err == nil {
		t.Error("unterminated quoted bind: want error")
	}
	for _, sql := range []string{"SELECT nq'[it's]'", "SELECT NQ'(x)'", "SELECT Nq'!x!'"} {
		toks, err := lexOne(keywords.DialectOracle, sql)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		if toks[1].Token.Type != models.TokenTypeSingleQuotedString || toks[1].Token.Quote != 'n' {
			t.Errorf("%s: %+v", sql, toks[1])
		}
	}
	// Outside Oracle nq is an ordinary word.
	toks, err = lexOne(keywords.DialectPostgreSQL, "SELECT nq 'x'")
	if err != nil || toks[1].Token.Type == models.TokenTypeSingleQuotedString && toks[1].Token.Quote == 'n' {
		t.Errorf("postgresql nq: %v %+v", err, toks)
	}
}

// TestGenericPrefixedLiterals: the generic dialect reads N'..', X'..', B'..'.
func TestGenericPrefixedLiterals(t *testing.T) {
	toks, err := lexOne(keywords.DialectGeneric, "SELECT N'a', X'1F', B'101'")
	if err != nil {
		t.Fatal(err)
	}
	want := []models.TokenType{models.TokenTypeSelect, models.TokenTypeNationalStringLiteral, models.TokenTypeComma,
		models.TokenTypeHexStringLiteral, models.TokenTypeComma, models.TokenTypeByteStringLiteral, models.TokenTypeEOF}
	if len(toks) < len(want) {
		t.Fatalf("got %d tokens: %+v", len(toks), toks)
	}
	for i, w := range want {
		if toks[i].Token.Type != w {
			t.Errorf("token %d: %v, want %v", i, toks[i].Token.Type, w)
		}
	}
}

// TestLegacyLexing: LegacyLexing restores the token shapes of releases before
// v1.19 (stored fingerprints depend on them) and PutTokenizer clears it.
func TestLegacyLexing(t *testing.T) {
	cases := []struct {
		d       keywords.SQLDialect
		sql     string
		current string
		legacy  string
	}{
		{keywords.DialectPostgreSQL, "a @? b", "a @? b", "a @ ? b"},
		{keywords.DialectPostgreSQL, "a <#> b", "a <#> b", "a < #> b"},
		{keywords.DialectPostgreSQL, "a !~~ b", "a !~~ b", "a !~ ~ b"},
		{keywords.DialectPostgreSQL, "a <<= b", "a <<= b", "a << = b"},
		{keywords.DialectSQLServer, "a !< b", "a >= b", "a ! < b"},
		{keywords.DialectOracle, "a ^= b", "a != b", "a ^ = b"},
		{keywords.DialectOracle, `a = :"B"`, `a = :"B"`, `a = : B`},
		{keywords.DialectMySQL, "10--5", "10 - - 5", "10"},
		{keywords.DialectMySQL, "@`v`", "@`v`", "@ v"},
		{keywords.DialectGeneric, "N'a'", "a", "N a"},
		{keywords.DialectPostgreSQL, "1 /* a /* b */ c */ 2", "1 2", "1 c * / 2"},
	}
	for _, c := range cases {
		cur, _ := lexValues(t, c.d, c.sql)
		if cur != c.current {
			t.Errorf("%s %q: tokens %q, want %q", c.d, c.sql, cur, c.current)
		}
		tkz, err := NewWithDialect(c.d)
		if err != nil {
			t.Fatal(err)
		}
		tkz.LegacyLexing(true)
		toks, err := tkz.TokenizeString(c.sql)
		if err != nil {
			t.Fatalf("%s %q: legacy: %v", c.d, c.sql, err)
		}
		var vals []string
		for _, tk := range toks {
			if tk.Token.Type != models.TokenTypeEOF {
				vals = append(vals, tk.Token.Value)
			}
		}
		if got := strings.Join(vals, " "); got != c.legacy {
			t.Errorf("%s %q: legacy tokens %q, want %q", c.d, c.sql, got, c.legacy)
		}
	}

	tkz := GetTokenizer()
	tkz.LegacyLexing(true)
	PutTokenizer(tkz)
	if got := GetTokenizer(); got.legacyLexing {
		t.Error("PutTokenizer leaked the legacy setting")
	}
}

// TestOracleQuotedBindNotPathAccess: an Oracle quoted bind starts a token, so
// the Snowflake path access src:"customer id" (a colon touching the name
// before it) is not read as one.
func TestOracleQuotedBindNotPathAccess(t *testing.T) {
	tkz, err := NewWithDialect(keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	toks, err := tkz.TokenizeString(`SELECT src:"customer id" FROM t`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range toks {
		if tk.Token.Type == models.TokenTypePlaceholder {
			t.Errorf("path access read as a bind placeholder %q", tk.Token.Value)
		}
	}
	toks, err = tkz.TokenizeString(`SELECT * FROM t WHERE a = :"My Bind"`)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tk := range toks {
		if tk.Token.Type == models.TokenTypePlaceholder && tk.Token.Value == `:"My Bind"` {
			found = true
		}
	}
	if !found {
		t.Error(`:"My Bind" is not one placeholder`)
	}
}
