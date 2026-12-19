// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// refUtilityWordMax is utilityWordMax as it was before it interned keywords
// and memoized words: strings.ToUpper on every eligible word.
func refUtilityWordMax(p *Parser, i, limit int) string {
	if i < 0 || i >= len(p.tokens) {
		return ""
	}
	tok := &p.tokens[i]
	v := tok.Token.Value
	if v == "" || len(v) > limit || tok.Token.Quote != 0 || isQuotedSpan(tok) {
		return ""
	}
	switch tok.Token.Type {
	case models.TokenTypeDoubleQuotedString, models.TokenTypeString,
		models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeNumber, models.TokenTypePlaceholder:
		return ""
	}
	for j := 0; j < len(v); j++ {
		c := v[j]
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') {
			return ""
		}
	}
	return strings.ToUpper(v)
}

// refRenderTokenRange is renderTokenRange as it was before it reused the
// rendering of the outermost T-SQL block.
func refRenderTokenRange(p *Parser, start, end int) string {
	var sb strings.Builder
	for i := start; i < end && i < len(p.tokens); i++ {
		tok := &p.tokens[i]
		if tok.Token.Type == models.TokenTypeEOF {
			break
		}
		if i > start && p.needsSpaceBefore(&p.tokens[i-1], tok) {
			sb.WriteByte(' ')
		}
		p.writeTokenSource(&sb, tok)
	}
	return sb.String()
}

// corpusTokenStreams tokenizes every .sql file of the repository's testdata
// (each file whole) plus generated T-SQL blocks with mixed-case words.
func corpusTokenStreams(t *testing.T) [][]models.TokenWithSpan {
	t.Helper()
	var sqls []string
	err := filepath.WalkDir("../../../testdata", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sqls = append(sqls, string(b))
		return nil
	})
	if err != nil {
		t.Fatalf("walk testdata: %v", err)
	}
	words := []string{"begin", "End", "TRY", "catch", "update", "dbo", "Accounts", "Balance",
		"set", "where", "x_y", "_", "group_replication", "abcdefghijklmnopqrstuvwxyz", "if", "else",
		"print", "commit", "Transaction", "rollback", "THROW", "[Quoted]", "`q`", "'str'", "N'nat'",
		"@v", "1", ";", "(", ")", ".", ",", "--c\n", "/*c*/"}
	r := newDetRand(1047)
	for range 400 {
		var sb strings.Builder
		for n := r.Intn(60); n >= 0; n-- {
			sb.WriteString(words[r.Intn(len(words))])
			if r.Intn(4) != 0 {
				sb.WriteByte(' ')
			}
		}
		sqls = append(sqls, sb.String())
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	var streams [][]models.TokenWithSpan
	for _, sql := range sqls {
		tkz.Reset()
		toks, err := tkz.Tokenize([]byte(sql))
		if err != nil {
			continue
		}
		streams = append(streams, append([]models.TokenWithSpan(nil), toks...))
	}
	if len(streams) < 100 {
		t.Fatalf("only %d token streams", len(streams))
	}
	return streams
}

// checkUtilityWords compares utilityWord and utilityWordMax with the
// reference over every token of p, twice so the second pass reads the memo.
func checkUtilityWords(t *testing.T, p *Parser, ctx string) int {
	t.Helper()
	n := 0
	for pass := 0; pass < 2; pass++ {
		for i := -1; i <= len(p.tokens); i++ {
			if got, want := p.utilityWord(i), refUtilityWordMax(p, i, maxUtilityWordLen); got != want {
				t.Fatalf("%s pass %d: utilityWord(%d) = %q, want %q", ctx, pass, i, got, want)
			}
			if got, want := p.utilityWordMax(i, maxReplicationWordLen), refUtilityWordMax(p, i, maxReplicationWordLen); got != want {
				t.Fatalf("%s pass %d: utilityWordMax(%d) = %q, want %q", ctx, pass, i, got, want)
			}
			n++
		}
	}
	return n
}

// TestUtilityWordParity checks the interned and memoized utilityWord against
// strings.ToUpper over every corpus token, in a dialect without the memo and
// in SQL Server, also after the token slice is swapped without a reset and
// inside token views.
func TestUtilityWordParity(t *testing.T) {
	streams := corpusTokenStreams(t)
	checked := 0
	for _, dialect := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectSQLServer, keywords.DialectPostgreSQL} {
		p := NewParser(WithDialect(string(dialect)))
		for k, toks := range streams {
			p.tokens = p.preprocess(toks)
			checked += checkUtilityWords(t, p, string(dialect))
			// Another stream in the same parse: the memo of the previous one
			// must not leak into it.
			p.tokens = p.preprocess(streams[(k+1)%len(streams)])
			checked += checkUtilityWords(t, p, string(dialect)+" swapped")
			if len(p.tokens) > 4 {
				view := p.enterTokenView(len(p.tokens) / 2)
				checked += checkUtilityWords(t, p, string(dialect)+" view")
				p.leaveTokenView(&view)
				checked += checkUtilityWords(t, p, string(dialect)+" restored")
			}
			if k%3 == 0 {
				p.Reset()
			}
		}
		p.Release()
	}
	t.Logf("%d words checked", checked)
}

// TestUtilityWordMemoAllocs checks that a SQL Server parse upper-cases each
// mixed-case word once, and that lower-case keywords never allocate.
func TestUtilityWordMemoAllocs(t *testing.T) {
	tkz := tokenizer.GetTokenizer()
	toks, err := tkz.Tokenize([]byte("update dbo.Accounts set Balance = Balance - 100 where AccountId = 1"))
	if err != nil {
		t.Fatal(err)
	}
	toks = append([]models.TokenWithSpan(nil), toks...)
	tokenizer.PutTokenizer(tkz)

	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	p.tokens = p.preprocess(toks)
	for i := range p.tokens {
		p.utilityWord(i)
	}
	if n := testing.AllocsPerRun(50, func() {
		for i := range p.tokens {
			p.utilityWord(i)
		}
	}); n != 0 {
		t.Errorf("memoized SQL Server words allocate %v times per pass", n)
	}

	g := NewParser()
	defer g.Release()
	toks2 := make([]models.TokenWithSpan, 0, 4)
	for _, w := range []string{"update", "set", "where", "begin"} {
		toks2 = append(toks2, models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeIdentifier, Value: w}})
	}
	g.tokens = toks2
	if n := testing.AllocsPerRun(50, func() {
		for i := range g.tokens {
			g.utilityWord(i)
		}
	}); n != 0 {
		t.Errorf("lower-case keywords allocate %v times per pass", n)
	}
}

// checkTokenRanges compares renderTokenRange with the reference over ranges
// of every start.
func checkTokenRanges(t *testing.T, p *Parser, ctx string) int {
	t.Helper()
	n := 0
	size := len(p.tokens)
	// Every start of short streams, about 64 spread over long ones, and
	// the starts next to the end (in a view, its hidden boundary token).
	var starts []int
	for start := 0; start <= size; start += max(1, size/64) {
		starts = append(starts, start)
	}
	starts = append(starts, size-3, size-2, size-1, size)
	for _, start := range starts {
		if start < 0 {
			continue
		}
		for _, end := range []int{start, start + 1, start + 2, start + 7, start + 31, size - 1, size, size + 1} {
			if end < start {
				continue
			}
			if got, want := p.renderTokenRange(start, end), refRenderTokenRange(p, start, end); got != want {
				t.Fatalf("%s: renderTokenRange(%d, %d) = %q, want %q", ctx, start, end, got, want)
			}
			n++
		}
	}
	return n
}

// renderRangeRaceStride is the stream stride of TestRenderTokenRangeNestParity
// under the race detector.
const renderRangeRaceStride = 4

// TestRenderTokenRangeNestParity checks that renderTokenRange, which reads
// the outermost T-SQL block's rendering while one is active, returns what
// rendering the tokens does: with the whole stream as the block, inside
// nested token views whose boundary token is hidden, and after them.
func TestRenderTokenRangeNestParity(t *testing.T) {
	streams := corpusTokenStreams(t)
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	checked := 0
	for k, toks := range streams {
		// Under -race every renderRangeRaceStride-th stream (see
		// internal/racedetect) keeps the package inside its 120s limit.
		if !racedetect.Keep(k, renderRangeRaceStride) {
			continue
		}
		if len(toks) > 3000 {
			toks = toks[:3000]
		}
		p.tokens = p.preprocess(toks)
		p.tsqlNestBegin(0, len(p.tokens))
		checked += checkTokenRanges(t, p, "block")
		if size := len(p.tokens); size > 6 {
			outer := p.enterTokenView(size * 2 / 3)
			checked += checkTokenRanges(t, p, "view")
			inner := p.enterTokenView(size / 3)
			checked += checkTokenRanges(t, p, "nested view")
			p.leaveTokenView(&inner)
			checked += checkTokenRanges(t, p, "view restored")
			p.leaveTokenView(&outer)
		}
		checked += checkTokenRanges(t, p, "restored")
		if k%2 == 0 {
			p.tsqlNest.reset()
			checked += checkTokenRanges(t, p, "inactive")
		}
		p.Reset()
	}
	t.Logf("%d ranges checked", checked)
}

// TestTSQLBodyStackNestedInTrigger parses an outermost block inside a
// trigger body, whose statements are stacked while the block's own state is
// reset, and blocks nested several deep.
func TestTSQLBodyStackNestedInTrigger(t *testing.T) {
	sql := `CREATE TRIGGER dbo.trg ON dbo.t AFTER INSERT AS
BEGIN
    SET NOCOUNT ON
    BEGIN TRY
        UPDATE dbo.t SET a = 1
        BEGIN
            PRINT 'x'
            BEGIN SELECT 1; SELECT 2 END
        END
    END TRY
    BEGIN CATCH
        THROW
    END CATCH
    INSERT INTO dbo.log (m) SELECT N'done' FROM inserted
END`
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	// The SQL() of origin/main before the body statements were stacked.
	const want = tsqlTriggerNestedWant
	if got := tree.SQL(); got != want {
		t.Errorf("SQL()\n got %q\nwant %q", got, want)
	}
	p := GetParser()
	defer PutParser(p)
	if p.tsqlNest != nil && len(p.tsqlNest.bodies) != 0 {
		t.Errorf("pooled parser keeps %d stacked statements", len(p.tsqlNest.bodies))
	}
}

const tsqlTriggerNestedWant = "CREATE TRIGGER dbo.trg ON dbo.t AFTER INSERT AS BEGIN SET NOCOUNT ON BEGIN TRY " +
	"UPDATE dbo.t SET a = 1 BEGIN PRINT 'x' BEGIN SELECT 1; SELECT 2 END END END TRY BEGIN CATCH THROW END CATCH " +
	"INSERT INTO dbo.log (m) SELECT N'done' FROM inserted END"

// manyTSQLBlocks returns a SQL Server script of n top-level IF ... BEGIN ...
// END blocks with lower-case words, the shape that ends an outermost block
// many times in one parse.
func manyTSQLBlocks(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString("if @x = 1 begin select colA, colB from dbo.someTable where colC = 1; end\n")
	}
	return sb.String()
}

// TestUtilityWordMemoLifetime checks that the words memo lives for the whole
// parse: ending an outermost block keeps it (clearing it there made scripts
// of many blocks quadratic), Parser.Reset clears it, a token view grows it
// to the whole parse at once, and a large memo is not pooled.
func TestUtilityWordMemoLifetime(t *testing.T) {
	tkz := tokenizer.GetTokenizer()
	toks, err := tkz.Tokenize([]byte(manyTSQLBlocks(40)))
	if err != nil {
		t.Fatal(err)
	}
	toks = append([]models.TokenWithSpan(nil), toks...)
	tokenizer.PutTokenizer(tkz)

	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	p.tokens = p.preprocess(toks)
	full := len(p.tokens)

	// A view grows the memo to the whole parse at once.
	view := p.enterTokenView(10)
	p.utilityWord(0)
	if got := len(p.tsqlNest.words); got != full {
		t.Fatalf("memo covers %d tokens after a word in a view, want the whole parse, %d", got, full)
	}
	p.leaveTokenView(&view)

	for i := range p.tokens {
		p.utilityWord(i)
	}
	filled := 0
	for _, w := range p.tsqlNest.words {
		if w != "" {
			filled++
		}
	}
	if filled == 0 {
		t.Fatal("no words memoized")
	}

	// Ending outermost blocks keeps the memo, so the words stay memoized.
	for b := 0; b < 5; b++ {
		p.tsqlNestBegin(b*10, b*10+8)
		p.tsqlNest.reset()
	}
	kept := 0
	for _, w := range p.tsqlNest.words {
		if w != "" {
			kept++
		}
	}
	if kept != filled || len(p.tsqlNest.words) != full {
		t.Fatalf("after block ends the memo holds %d of %d words over %d tokens, want all over %d", kept, filled, len(p.tsqlNest.words), full)
	}
	if n := testing.AllocsPerRun(20, func() {
		for i := range p.tokens {
			p.utilityWord(i)
		}
	}); n != 0 {
		t.Errorf("words allocate %v times per pass after block ends", n)
	}

	// Parser.Reset clears it, so a pooled parser keeps no words.
	p.Reset()
	if words := p.tsqlNest.words; len(words) != 0 {
		t.Fatalf("memo holds %d tokens after Reset", len(words))
	} else if words = words[:cap(words)]; words != nil {
		for i, w := range words {
			if w != "" {
				t.Fatalf("memo keeps word %q at %d after Reset", w, i)
			}
		}
	}

	// A memo larger than maxPooledTSQLWords is dropped by Reset.
	big := make([]models.TokenWithSpan, 0, maxPooledTSQLWords+2)
	for len(big) < maxPooledTSQLWords+1 {
		big = append(big, models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "colA"}})
	}
	big = append(big, models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeEOF}})
	WithDialect(string(keywords.DialectSQLServer))(p) // Reset cleared it
	p.tokens = big
	p.utilityWord(maxPooledTSQLWords)
	if cap(p.tsqlNest.words) <= maxPooledTSQLWords {
		t.Fatalf("memo capacity %d, want more than %d", cap(p.tsqlNest.words), maxPooledTSQLWords)
	}
	p.Reset()
	if p.tsqlNest.words != nil {
		t.Fatalf("Reset pooled a memo of capacity %d", cap(p.tsqlNest.words))
	}
}

// TestTSQLManyBlocksParity checks parsing a script of many outermost blocks
// against the same blocks parsed one at a time.
func TestTSQLManyBlocksParity(t *testing.T) {
	const n = 300
	tree, err := ParseWithDialect(manyTSQLBlocks(n), keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	one, err := ParseWithDialect(manyTSQLBlocks(1), keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(one)
	if len(one.Statements) != 1 || len(tree.Statements) != n {
		t.Fatalf("got %d and %d statements, want 1 and %d", len(one.Statements), len(tree.Statements), n)
	}
	want, ok := one.Statements[0].(interface{ SQL() string })
	if !ok {
		t.Fatalf("%T has no SQL()", one.Statements[0])
	}
	for i, stmt := range tree.Statements {
		got, ok := stmt.(interface{ SQL() string })
		if !ok || got.SQL() != want.SQL() {
			t.Fatalf("statement %d: %T %v, want %q", i, stmt, stmt, want.SQL())
		}
	}
}
