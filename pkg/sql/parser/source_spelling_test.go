// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// formatTokens tokenizes sql for dialect d as the format entry points do and
// returns a copy of the tokens.
func formatTokens(t *testing.T, sql string, d keywords.SQLDialect) []models.TokenWithSpan {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	return append([]models.TokenWithSpan(nil), toks...)
}

// TestParseTokensForFormat_Certification checks which format parses certify
// their source spellings: queries whose syntax words are upper case in the
// source, never a word read as syntax in another case, another statement
// kind, a data-modifying CTE body or non-ASCII source.
func TestParseTokensForFormat_Certification(t *testing.T) {
	if parsehook.ParseTokensForFormat == nil {
		t.Fatal("parsehook.ParseTokensForFormat is not installed")
	}
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    bool
	}{
		{"", "select a, b from t where c = 1", true},
		{keywords.DialectPostgreSQL, "SELECT a FROM t UNION SELECT b FROM u", true},
		{keywords.DialectPostgreSQL, "select interval '1' DAY from t", true},
		{keywords.DialectPostgreSQL, "select interval '1' day from t", false},
		{keywords.DialectPostgreSQL, "SELECT EXTRACT(year FROM d) FROM t", false},
		{keywords.DialectPostgreSQL, "SELECT extract(YEAR FROM d) FROM t", false},
		{keywords.DialectPostgreSQL, "SELECT * FROM t, lateral (SELECT 1) s", false},
		{keywords.DialectPostgreSQL, "SELECT * FROM t, LATERAL (SELECT 1) s", true},
		{keywords.DialectPostgreSQL, "SELECT a FROM t WHERE a = any (ARRAY[1])", false},
		{keywords.DialectPostgreSQL, "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", false},
		{keywords.DialectPostgreSQL, "SELECT 'é' FROM t", false},
		{keywords.DialectPostgreSQL, "INSERT INTO t VALUES (1)", false},
		{keywords.DialectPostgreSQL, "SELECT 1; INSERT INTO t VALUES (1)", false},
		{keywords.DialectSnowflake, "SELECT a FROM t qualify ROW_NUMBER() OVER (ORDER BY a) = 1", false},
		{keywords.DialectSnowflake, "SELECT a FROM t QUALIFY row_number() OVER (ORDER BY a) = 1", true},
		{keywords.DialectMySQL, "SELECT a div 2 FROM t", false},
		{keywords.DialectOracle, "SELECT a FROM t minus SELECT b FROM u", false},
		{keywords.DialectOracle, "SELECT a FROM t MINUS SELECT b FROM u", true},
		{keywords.DialectClickHouse, "SELECT a FROM t FORMAT JSONEachRow", true},
		{keywords.DialectClickHouse, "SELECT a FROM t format JSONEachRow", false},
		// "@@ a" renders as "@@a", one word to the SQL Server tokenizer.
		{keywords.DialectSQLServer, "SELECT @@ a A", false},
		{keywords.DialectSQLServer, "SELECT @@a A", true},
		{keywords.DialectMySQL, "SELECT @@ session.a A", false},
		{keywords.DialectMySQL, "SELECT @@session.a A", true},
		// A quoted "@a" is written bare, and MySQL reads @a.b as one variable.
		{keywords.DialectMySQL, `SELECT a FROM "@A"."T" A, t`, false},
		{keywords.DialectMySQL, "SELECT a FROM `@A`.`T` A, t", false},
		{keywords.DialectSQLServer, `SELECT a FROM [@A].[T] A, t`, false},
		{keywords.DialectMySQL, "SELECT a FROM `A`.`T` A, t", true},
		// A quoted "A0." is written A0."", exposing the word A0.
		{keywords.DialectOracle, `SELECT "A0.".a0`, false},
		{keywords.DialectSQLite, `SELECT t1.a AS "x.y" FROM t t1`, false},
		{keywords.DialectClickHouse, `SELECT a FROM "{t:Identifier}"`, false},
		{keywords.DialectSnowflake, `SELECT * FROM "My Table" WHERE "Mixed Case Col" = 1`, true},
		// A type the renderer quotes whole hides its words.
		{keywords.DialectClickHouse, "SELECT 0::A(!0 0) a", false},
		{keywords.DialectPostgreSQL, "SELECT CAST(x AS VARCHAR(10)), y::numeric(10, 2) FROM t", true},
	}
	for _, c := range cases {
		toks := formatTokens(t, c.sql, c.dialect)
		tree, certified, release, err := parsehook.ParseTokensForFormat(toks, c.sql, c.dialect)
		release.Release()
		if err != nil {
			t.Errorf("%s %q: %v", c.dialect, c.sql, err)
			continue
		}
		ast.ReleaseAST(tree)
		if certified != c.want {
			t.Errorf("%s %q: certified = %v, want %v", c.dialect, c.sql, certified, c.want)
		}
	}
}

// TestParseTokensForFormat_MatchesParse checks that a format parse builds the
// tree and the error of the ordinary token parse.
func TestParseTokensForFormat_MatchesParse(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{"", "SELECT a FROM t WHERE b IN (1, 2)"},
		{keywords.DialectPostgreSQL, "WITH c AS (SELECT 1) SELECT * FROM c, LATERAL (SELECT 2) s"},
		{keywords.DialectMySQL, "SELECT a FROM t USE INDEX (i) WHERE MATCH (a) AGAINST ('x' IN BOOLEAN MODE)"},
		{keywords.DialectOracle, "SELECT a FROM t START WITH b IS NULL CONNECT BY PRIOR a = b"},
		{keywords.DialectOracle, "SELECT a FROM"},
		{keywords.DialectSQLServer, "SELECT TOP 1 a FROM t WITH (NOLOCK)"},
		{keywords.DialectPostgreSQL, "SELECT FROM WHERE"},
	}
	for _, c := range cases {
		toks := formatTokens(t, c.sql, c.dialect)
		got, _, release, gotErr := parsehook.ParseTokensForFormat(append([]models.TokenWithSpan(nil), toks...), c.sql, c.dialect)
		release.Release()
		var want *ast.AST
		var wantErr error
		if c.dialect == keywords.DialectOracle {
			want, wantErr = ParseWithDialect(c.sql, c.dialect)
		} else {
			p := GetParser()
			if c.dialect != "" {
				p.ApplyOptions(WithDialect(string(c.dialect)))
			}
			want, wantErr = p.ParseFromModelTokens(toks)
			PutParser(p)
		}
		switch {
		case (gotErr == nil) != (wantErr == nil):
			t.Errorf("%s %q: error %v, want %v", c.dialect, c.sql, gotErr, wantErr)
		case gotErr != nil:
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("%s %q: error %q, want %q", c.dialect, c.sql, gotErr, wantErr)
			}
		default:
			if g, w := statementsSQL(got), statementsSQL(want); g != w {
				t.Errorf("%s %q: tree %q, want %q", c.dialect, c.sql, g, w)
			}
		}
		if got != nil {
			ast.ReleaseAST(got)
		}
		if want != nil {
			ast.ReleaseAST(want)
		}
	}
}

// statementsSQL renders the statements of tree with their SQL methods.
func statementsSQL(tree *ast.AST) string {
	s := ""
	for _, stmt := range tree.Statements {
		if sq, ok := stmt.(interface{ SQL() string }); ok {
			s += sq.SQL() + ";"
		}
	}
	return s
}

// TestSpellNotesOnlyInFormatParse checks that an ordinary parse records no
// spelling notes, and that Reset clears the notes of a format parse so a
// pooled parser never carries them into the next parse.
func TestSpellNotesOnlyInFormatParse(t *testing.T) {
	sql := "select interval '1' day, extract(year from d) from t, lateral (select 1) s"
	toks := formatTokens(t, sql, keywords.DialectPostgreSQL)
	p := GetParser()
	defer PutParser(p)
	p.ApplyOptions(WithDialect(string(keywords.DialectPostgreSQL)))
	tree, err := p.ParseFromModelTokens(toks)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ast.ReleaseAST(tree)
	if p.spell != 0 {
		t.Fatalf("ordinary parse left spell = %#x, want 0", p.spell)
	}

	p.Reset()
	p.ApplyOptions(WithDialect(string(keywords.DialectPostgreSQL)))
	p.spell = spellFormat
	tree, err = p.ParseFromModelTokens(formatTokens(t, sql, keywords.DialectPostgreSQL))
	if err != nil {
		t.Fatalf("format parse: %v", err)
	}
	ast.ReleaseAST(tree)
	if p.spell&spellNonUpper == 0 {
		t.Fatalf("format parse of lower-case syntax words left spell = %#x, want spellNonUpper set", p.spell)
	}
	p.Reset()
	if p.spell != 0 {
		t.Fatalf("Reset left spell = %#x, want 0", p.spell)
	}
}

// TestIdentifierBornKeywords checks that the words the tokenizer reads as
// identifiers and preprocessing retypes as keywords count as source words.
func TestIdentifierBornKeywords(t *testing.T) {
	for _, typ := range []models.TokenType{models.TokenTypeAny, models.TokenTypeSome, models.TokenTypeLateral, models.TokenTypeMember} {
		if !maySpellSourceWord(typ) {
			t.Errorf("maySpellSourceWord(%v) = false, want true", typ)
		}
	}
	for _, typ := range []models.TokenType{models.TokenTypeSelect, models.TokenTypeFrom, models.TokenTypeNumber, models.TokenTypeString} {
		if maySpellSourceWord(typ) {
			t.Errorf("maySpellSourceWord(%v) = true, want false", typ)
		}
	}
	if !maySpellSourceWord(models.TokenTypeIdentifier) {
		t.Error("maySpellSourceWord(identifier) = false, want true")
	}
}
