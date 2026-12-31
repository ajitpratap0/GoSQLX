// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// hostTokens returns the placeholder tokens of sql and whether it tokenizes.
func hostTokens(t *testing.T, tkz *Tokenizer, sql string) []models.TokenWithSpan {
	t.Helper()
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("Tokenize(%q): %v", sql, err)
	}
	var out []models.TokenWithSpan
	for _, tok := range toks {
		if tok.Token.Type == models.TokenTypePlaceholder {
			out = append(out, tok)
		}
	}
	return out
}

func TestHostParameters(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect // "" runs every dialect
		sql     string
		want    string // the placeholders, separated by spaces
	}{
		{"", "SELECT a FROM t WHERE a = :id AND b = ? AND c = %s AND d = %(name)s", ":id ? %s %(name)s"},
		{"", "SELECT f(:a, %s), :b FROM t WHERE x IN (:1, ?2)", ":a %s :b :1 ?2"},
		{"", "SELECT a FROM t WHERE a = %b AND b = %t AND c = %(x y)s", "%b %t %(x y)s"},
		{"", "SELECT a FROM t WHERE a > -- why\n /* c */ %s AND b < /* d */ :b", "%s :b"},
		{"", "SELECT a FROM t LIMIT %s OFFSET :off", "%s :off"},
		{"", "SELECT a FROM t WHERE a LIKE %s", "%s"},
		// After an operand the characters are operators.
		{"", "SELECT a % s, a%s, 5 % s, (a) % s, 'x' % s FROM t", ""},
		{"", "SELECT t.a % s, a %% 2 FROM t", ""},
		{"", "SELECT '%s :id ?' FROM t", ""},
		{"", "SELECT a FROM t WHERE a = 1 -- :id %s ?\n", ""},
		{keywords.DialectPostgreSQL, "SELECT x::int, :x::int FROM t WHERE data ? 'k' AND data ?| y", ":x"},
		{keywords.DialectPostgreSQL, "SELECT a[1:n], a[:n], ARRAY[:n] FROM t", ":n"},
		{keywords.DialectPostgreSQL, "SELECT é = :é", ":é"},
		{keywords.DialectSnowflake, "SELECT v:a, v :b FROM t WHERE c = :id", ":id"},
		{keywords.DialectClickHouse, "SELECT a ? b :c FROM t WHERE x = :id", ":id"},
		{keywords.DialectSQLServer, "SELECT a FROM t ORDER BY a OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", "? ?"},
	}
	for _, tt := range tests {
		dialects := []keywords.SQLDialect{tt.dialect}
		if tt.dialect == "" {
			dialects = keywords.AllDialects()
		}
		for _, d := range dialects {
			tkz := GetTokenizer()
			tkz.SetDialect(d)
			tkz.SetHostSyntax(models.HostParameters)
			var got []string
			for _, tok := range hostTokens(t, tkz, tt.sql) {
				got = append(got, tok.Token.Value)
			}
			if s := strings.Join(got, " "); s != tt.want {
				t.Errorf("%s: %q: placeholders %q, want %q", d, tt.sql, s, tt.want)
			}
			PutTokenizer(tkz)
		}
	}
}

func TestHostParameterPosition(t *testing.T) {
	tkz := GetTokenizer()
	defer PutTokenizer(tkz)
	tkz.SetHostSyntax(models.HostParameters)
	toks := hostTokens(t, tkz, "SELECT é,\n %(näme)s, a")
	if len(toks) != 1 {
		t.Fatalf("got %d placeholders, want 1", len(toks))
	}
	want := models.TokenWithSpan{
		Token: models.Token{Type: models.TokenTypePlaceholder, Value: "%(näme)s", Long: true},
		Start: models.Location{Line: 2, Column: 2},
		End:   models.Location{Line: 2, Column: 11},
	}
	if toks[0] != want {
		t.Errorf("got %+v, want %+v", toks[0], want)
	}
}

// Without the setting nothing changes, and the pool does not keep it.
func TestHostSyntaxOffByDefault(t *testing.T) {
	tkz := GetTokenizer()
	tkz.SetHostSyntax(models.HostParameters)
	if !tkz.HostSyntax().Has(models.HostParameters) {
		t.Fatal("HostSyntax does not return the setting")
	}
	hostTokens(t, tkz, "SELECT 1")
	if got := len(hostTokens(t, tkz, "SELECT %s")); got != 1 {
		t.Errorf("second Tokenize: got %d placeholders, want 1: the setting must survive", got)
	}
	PutTokenizer(tkz)
	if tkz.HostSyntax() != 0 {
		t.Error("PutTokenizer kept the host syntax")
	}

	plain := GetTokenizer()
	defer PutTokenizer(plain)
	if got := hostTokens(t, plain, "SELECT a FROM t WHERE a = %s AND b = :id"); len(got) != 0 {
		t.Errorf("placeholders without the setting: %v", got)
	}
}
