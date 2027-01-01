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

package parser

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// The hot-path probes keep a fast path in front of the check they replaced:
// a tokenTypeSet instead of an isAnyType argument list, an inline dialect
// test in front of an out-of-line slow path. The tests below hold each one
// to the predicate it replaced, written out here as it was.

// maxProbeTokenType bounds the token types the set tests sweep: every
// models.TokenType constant is below it.
const maxProbeTokenType = 1024

// tokenSetCases pairs each package-level tokenTypeSet with the isAnyType
// argument list it replaced.
var tokenSetCases = []struct {
	name  string
	set   *tokenTypeSet
	types []models.TokenType
}{
	{"joinKeywordTypes", joinKeywordTypes, []models.TokenType{
		models.TokenTypeJoin, models.TokenTypeInner, models.TokenTypeLeft,
		models.TokenTypeRight, models.TokenTypeFull, models.TokenTypeCross,
		models.TokenTypeNatural,
	}},
	{"tableConstraintStartTypes", tableConstraintStartTypes, []models.TokenType{
		models.TokenTypePrimary, models.TokenTypeForeign,
		models.TokenTypeUnique, models.TokenTypeCheck, models.TokenTypeConstraint,
	}},
	{"unionExceptTypes", unionExceptTypes, []models.TokenType{
		models.TokenTypeUnion, models.TokenTypeExcept,
	}},
	{"windowFrameUnitTypes", windowFrameUnitTypes, []models.TokenType{
		models.TokenTypeRows, models.TokenTypeRange, models.TokenTypeGroups,
	}},
}

func TestProbeParity_TokenTypeSets(t *testing.T) {
	for _, tc := range tokenSetCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, want := range tc.types {
				if int(want) >= len(tc.set) {
					t.Fatalf("%v (%d) does not fit a tokenTypeSet", want, want)
				}
			}
			p := &Parser{}
			for typ := models.TokenType(0); typ < maxProbeTokenType; typ++ {
				p.currentToken = &models.TokenWithSpan{Token: models.Token{Type: typ}}
				if got, want := tc.set.has(typ), p.isAnyType(tc.types...); got != want {
					t.Errorf("type %v (%d): set has = %v, isAnyType = %v", typ, typ, got, want)
				}
			}
		})
	}
}

// probeDialects is every dialect name, plus the unset and an unknown one.
func probeDialects() []string {
	ds := []string{"", "no-such-dialect"}
	for _, d := range keywords.AllDialects() {
		ds = append(ds, string(d))
	}
	return ds
}

// --- the predicates as they were ---

func legacyIsJoinKeyword(p *Parser) bool {
	if p.dialect == string(keywords.DialectClickHouse) &&
		p.isAnyType(models.TokenTypeLeft, models.TokenTypeInner) &&
		p.peekToken().Token.Type == models.TokenTypeArray {
		return false
	}
	if p.isAnyType(
		models.TokenTypeJoin, models.TokenTypeInner, models.TokenTypeLeft,
		models.TokenTypeRight, models.TokenTypeFull, models.TokenTypeCross,
		models.TokenTypeNatural,
	) {
		return true
	}
	if p.dialect == string(keywords.DialectSQLServer) && p.isType(models.TokenTypeOuter) {
		return true
	}
	if p.dialect == string(keywords.DialectClickHouse) && p.isTokenMatch("GLOBAL") {
		return true
	}
	if p.dialect == string(keywords.DialectClickHouse) &&
		(p.isType(models.TokenTypeAny) || p.isType(models.TokenTypeAll)) {
		return true
	}
	return p.isExtJoinStart()
}

func legacyNameQuoteRelevant(p *Parser, quote rune) bool {
	v := p.currentToken.Token.Value
	bareVariable := len(v) > 1 && v[0] == '@' && p.currentToken.Token.Quote == 0 && p.names != namesStable
	return quote != 0 || p.dialect == string(keywords.DialectOracle) || bareVariable
}

func legacyIsOracleBareHashName(p *Parser) bool {
	return p.dialect == string(keywords.DialectOracle) &&
		strings.IndexByte(p.currentToken.Token.Value, '#') > 0
}

func legacyIsSnowflakeStageStart(p *Parser) bool {
	if p.dialect != string(keywords.DialectSnowflake) {
		return false
	}
	cur := p.currentToken
	switch cur.Token.Type {
	case models.TokenTypePlaceholder:
		return strings.HasPrefix(cur.Token.Value, "@")
	case models.TokenTypeAtSign:
		next := p.peekToken()
		if !tokensAdjacent(cur, next) {
			return false
		}
		switch next.Token.Type {
		case models.TokenTypeTilde:
			return true
		case models.TokenTypeMod:
			name := p.tokenAt(2)
			return tokensAdjacent(next, &name) && name.Token.Type == models.TokenTypeIdentifier
		}
	}
	return false
}

func legacyIsClickHouseKeywordCTEName(p *Parser) bool {
	return p.isClickHouseFinalName() &&
		p.peekTypeAt(1) == models.TokenTypeAs && p.peekTypeAt(2) == models.TokenTypeLParen
}

func legacyIsClickHouseIntoOutfile(p *Parser) bool {
	return p.dialect == string(keywords.DialectClickHouse) && p.isType(models.TokenTypeInto) &&
		equalsUpper(p.peekToken().Token.Value, "OUTFILE")
}

func legacyIsProcedureClauseStart(p *Parser) bool {
	return p.IsMariaDB() && p.isUnquotedWord("PROCEDURE") && p.peekTypeAt(2) == models.TokenTypeLParen
}

func legacyIsLockInShareMode(p *Parser) bool {
	return p.isMySQLFamily() && p.isUnquotedWord("LOCK") && p.peekToken().Token.Type == models.TokenTypeIn
}

func legacyIsOrderSiblingsBy(p *Parser) bool {
	return p.isType(models.TokenTypeOrder) && p.dialect == string(keywords.DialectOracle) &&
		equalsUpper(p.peekToken().Token.Value, "SIBLINGS")
}

func legacySetOperatorPrecedence(p *Parser) int {
	switch {
	case p.isType(models.TokenTypeIntersect):
		return p.setOperatorPrecedence() // unchanged branch
	case p.isAnyType(models.TokenTypeUnion, models.TokenTypeExcept), p.isMinusSetOp():
		return 1
	}
	return 0
}

// probeParityCorpus holds SQL whose tokens put each probe on both sides of
// its answer, in every dialect.
var probeParityCorpus = []string{
	"SELECT a FROM t JOIN u ON t.id = u.id LEFT JOIN v USING (id) RIGHT JOIN w ON 1 = 1",
	"SELECT * FROM t INNER JOIN u ON 1 = 1 FULL OUTER JOIN v ON 1 = 1 CROSS JOIN w NATURAL JOIN x",
	"SELECT * FROM t LEFT ARRAY JOIN arr AS a ARRAY JOIN b GLOBAL JOIN u ON 1 = 1",
	"SELECT * FROM t ANY LEFT JOIN u ON 1 = 1 ALL INNER JOIN v ON 1 = 1 ASOF JOIN w ON 1 = 1",
	"SELECT * FROM t SEMI JOIN u ON 1 = 1 ANTI JOIN v ON 1 = 1 STRAIGHT_JOIN w ON 1 = 1",
	"SELECT * FROM t CROSS APPLY f(t.x) OUTER APPLY g(t.y) OUTER JOIN z ON 1 = 1",
	"SELECT * FROM @stage, @~, @%t, @db.s.stage/path/f.csv, @ ~, @% t",
	"WITH final AS (SELECT 1) SELECT * FROM final",
	"WITH final AS SELECT 1, final AS (x) SELECT 1",
	"SELECT a INTO OUTFILE 'f' FROM t INTO outfile 'g' INTO x",
	"SELECT a FROM t LIMIT 1 PROCEDURE ANALYSE(1, 2) PROCEDURE p",
	"SELECT a FROM t LOCK IN SHARE MODE LOCK x",
	"SELECT a FROM t ORDER SIBLINGS BY a ORDER BY b ORDER siblings",
	"SELECT 1 UNION SELECT 2 EXCEPT SELECT 3 INTERSECT SELECT 4 MINUS SELECT 5",
	"SELECT @@global.x, @a.b, @, @@, emp#, s.serial#, #t, \"@q\", `@b`, [x]",
	"SELECT \"Mixed\".\"Case\", `tick`.b, [br].c FROM \"s\".\"t\"",
	"CREATE TABLE t (a INT, PRIMARY KEY (a), FOREIGN KEY (a) REFERENCES u (b), UNIQUE (a), CHECK (a > 0), CONSTRAINT c UNIQUE (a))",
	"SELECT SUM(a) OVER (PARTITION BY b ORDER BY c ROWS BETWEEN 1 PRECEDING AND CURRENT ROW), " +
		"RANK() OVER (RANGE UNBOUNDED PRECEDING), x OVER (GROUPS 1 PRECEDING)",
}

func probeParityStreams(t *testing.T, d string) [][]models.TokenWithSpan {
	t.Helper()
	var streams [][]models.TokenWithSpan
	for _, sql := range probeParityCorpus {
		tkz := tokenizer.GetTokenizer()
		if d != "" {
			tkz.SetDialect(keywords.SQLDialect(d))
		}
		toks, err := tkz.Tokenize([]byte(sql))
		if err != nil {
			tokenizer.PutTokenizer(tkz)
			continue // a dialect that cannot tokenize this input
		}
		streams = append(streams, preprocessTokens(append([]models.TokenWithSpan(nil), toks...)))
		tokenizer.PutTokenizer(tkz)
	}
	return streams
}

func TestProbeParity_DialectProbes(t *testing.T) {
	nameModes := []nameRules{namesEngine, namesStable, namesRetarget}
	hits := map[string]int{}
	for _, d := range probeDialects() {
		t.Run("dialect="+d, func(t *testing.T) {
			streams := probeParityStreams(t, d)
			if len(streams) == 0 {
				t.Fatal("no input tokenized")
			}
			for _, mode := range nameModes {
				p := NewParser(WithDialect(d))
				p.names = mode
				for _, toks := range streams {
					p.tokens = toks
					for i := range toks {
						p.currentPos = i
						p.currentToken = &p.tokens[i]
						checkProbes(t, p, hits)
					}
				}
			}
		})
	}
	requireProbeHits(t, hits)
}

// TestProbeParity_DialectProbesSweep runs the probes beyond what the corpus
// tokenizes to: every token type with a few values, then the value-matched
// probes with every listed value, delimiter and following token.
func TestProbeParity_DialectProbesSweep(t *testing.T) {
	values := []string{"", "x", "@@g", "@a", "@", "emp#", "#t", "FINAL", "final", "GLOBAL", "ASOF",
		"SEMI", "ANTI", "STRAIGHT_JOIN", "OUTER", "LOCK", "PROCEDURE", "MODEL", "WINDOW", "MINUS", "minus"}
	nexts := []models.TokenWithSpan{
		{Token: models.Token{Type: models.TokenTypeArray, Value: "ARRAY"}},
		{Token: models.Token{Type: models.TokenTypeAs, Value: "AS"}},
		{Token: models.Token{Type: models.TokenTypeIn, Value: "IN"}},
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "OUTFILE"}},
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "SIBLINGS"}},
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "APPLY"}},
		{Token: models.Token{Type: models.TokenTypeJoin, Value: "JOIN"}},
	}
	wordTypes := []models.TokenType{models.TokenTypeIdentifier, models.TokenTypeKeyword,
		models.TokenTypeDoubleQuotedString, models.TokenTypePlaceholder, models.TokenTypeAtSign,
		models.TokenTypeLeft, models.TokenTypeOrder, models.TokenTypeInto, models.TokenTypeOuter,
		models.TokenTypeAny, models.TokenTypeAll, models.TokenTypeRows}
	lparen := models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeLParen, Value: "("}}
	hits := map[string]int{}
	for _, d := range probeDialects() {
		p := NewParser(WithDialect(d))
		at := func(cur, next models.TokenWithSpan) {
			p.tokens = append(p.tokens[:0], cur, next, lparen)
			p.currentPos = 0
			p.currentToken = &p.tokens[0]
			checkProbes(t, p, hits)
		}
		for _, mode := range []nameRules{namesEngine, namesStable} {
			p.names = mode
			for typ := models.TokenType(0); typ < maxProbeTokenType; typ++ {
				for _, v := range []string{"x", "@@g", "FINAL"} {
					for _, next := range nexts[:2] {
						at(models.TokenWithSpan{Token: models.Token{Type: typ, Value: v}}, next)
					}
				}
			}
			for _, typ := range wordTypes {
				for _, v := range values {
					for _, quote := range []rune{0, '"'} {
						for _, next := range nexts {
							at(models.TokenWithSpan{Token: models.Token{Type: typ, Value: v, Quote: quote}}, next)
						}
					}
				}
			}
		}
	}
	requireProbeHits(t, hits)
}

func checkProbes(t *testing.T, p *Parser, hits map[string]int) {
	t.Helper()
	tok := p.currentToken.Token
	check := func(name string, got, want bool) {
		t.Helper()
		if want {
			hits[name]++
		}
		if got != want {
			t.Errorf("%s at %v %q dialect=%q names=%d: got %v, want %v",
				name, tok.Type, tok.Value, p.dialect, p.names, got, want)
		}
	}
	check("isJoinKeyword", p.isJoinKeyword(), legacyIsJoinKeyword(p))
	for _, quote := range []rune{0, '"', '`', '['} {
		name := "nameQuoteRelevant/quoted"
		if quote == 0 {
			name = "nameQuoteRelevant/bare"
		}
		check(name, p.nameQuoteRelevant(quote), legacyNameQuoteRelevant(p, quote))
	}
	check("isOracleBareHashName", p.isOracleBareHashName(), legacyIsOracleBareHashName(p))
	check("isSnowflakeStageStart", p.isSnowflakeStageStart(), legacyIsSnowflakeStageStart(p))
	check("isClickHouseKeywordCTEName", p.isClickHouseKeywordCTEName(), legacyIsClickHouseKeywordCTEName(p))
	check("isClickHouseIntoOutfile", p.isClickHouseIntoOutfile(), legacyIsClickHouseIntoOutfile(p))
	check("isProcedureClauseStart", p.isProcedureClauseStart(), legacyIsProcedureClauseStart(p))
	check("isLockInShareMode", p.isLockInShareMode(), legacyIsLockInShareMode(p))
	check("isOrderSiblingsBy", p.isOrderSiblingsBy(), legacyIsOrderSiblingsBy(p))
	check("isMinusSetOp", p.isMinusSetOp(), p.isMinusSetOpToken(p.currentToken.Token))
	got, want := p.setOperatorPrecedence(), legacySetOperatorPrecedence(p)
	check("setOperatorPrecedence", got == want && want == 1, want == 1)
	if got != want {
		t.Errorf("setOperatorPrecedence at %v %q dialect=%q: got %d, want %d", tok.Type, tok.Value, p.dialect, got, want)
	}
}

// requireProbeHits fails unless every probe answered true somewhere, so the
// comparison covered both of its answers.
func requireProbeHits(t *testing.T, hits map[string]int) {
	t.Helper()
	for _, name := range []string{"isJoinKeyword", "nameQuoteRelevant/bare", "isOracleBareHashName",
		"isSnowflakeStageStart", "isClickHouseKeywordCTEName", "isClickHouseIntoOutfile",
		"isProcedureClauseStart", "isLockInShareMode", "isOrderSiblingsBy", "isMinusSetOp", "setOperatorPrecedence"} {
		if hits[name] == 0 {
			t.Errorf("%s never answered true: the inputs do not cover it", name)
		}
	}
}

// TestProbeParity_OracleNamesFlag holds the cached oracleNames flag to the
// dialect it mirrors through every way the dialect is set or cleared.
func TestProbeParity_OracleNamesFlag(t *testing.T) {
	check := func(p *Parser, how string) {
		t.Helper()
		if want := p.dialect == string(keywords.DialectOracle); p.oracleNames != want {
			t.Errorf("%s: oracleNames = %v with dialect %q", how, p.oracleNames, p.dialect)
		}
	}
	check(&Parser{}, "zero value")
	for _, d := range append(probeDialects(), "ORACLE", "Oracle") {
		p := NewParser(WithDialect(d))
		check(p, "NewParser("+d+")")
		p.ApplyOptions(WithDialect("oracle"))
		check(p, "ApplyOptions(oracle) after "+d)
		p.ApplyOptions(WithDialect(d))
		check(p, "ApplyOptions("+d+") after oracle")
		p.Reset()
		check(p, "Reset after "+d)

		pp := GetParser()
		check(pp, "GetParser")
		pp.ApplyOptions(WithDialect(d))
		check(pp, "pooled ApplyOptions("+d+")")
		PutParser(pp)
	}
}
