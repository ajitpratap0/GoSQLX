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

package keywords

import (
	"encoding/binary"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// CaseStyle represents the preferred keyword case style for SQL keywords.
type CaseStyle string

const (
	// CaseUpper enforces uppercase keywords (SELECT, FROM, WHERE).
	// This is the traditional SQL style and is recommended by most database vendors.
	CaseUpper CaseStyle = "upper"

	// CaseLower enforces lowercase keywords (select, from, where).
	// This style is preferred by some modern development teams for consistency
	// with application code conventions.
	CaseLower CaseStyle = "lower"
)

// sqlKeywords contains all recognized SQL keywords across multiple dialects.
// Keywords are stored in uppercase for case-insensitive matching.
//
// Includes keywords from:
//   - SQL-99 standard
//   - PostgreSQL (including v1.6.0 extensions)
//   - MySQL/MariaDB
//   - SQL Server (T-SQL)
//   - Oracle (PL/SQL)
//   - SQLite
var sqlKeywords = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "AND": true, "OR": true,
	"NOT": true, "IN": true, "IS": true, "NULL": true, "LIKE": true,
	"BETWEEN": true, "EXISTS": true, "CASE": true, "WHEN": true, "THEN": true,
	"ELSE": true, "END": true, "AS": true, "ON": true, "JOIN": true,
	"INNER": true, "LEFT": true, "RIGHT": true, "FULL": true, "OUTER": true,
	"CROSS": true, "NATURAL": true, "USING": true, "GROUP": true, "BY": true,
	"HAVING": true, "ORDER": true, "ASC": true, "DESC": true, "LIMIT": true,
	"OFFSET": true, "UNION": true, "ALL": true, "EXCEPT": true, "INTERSECT": true,
	"INSERT": true, "INTO": true, "VALUES": true, "UPDATE": true, "SET": true,
	"DELETE": true, "CREATE": true, "TABLE": true, "INDEX": true, "VIEW": true,
	"DROP": true, "ALTER": true, "ADD": true, "COLUMN": true, "CONSTRAINT": true,
	"PRIMARY": true, "KEY": true, "FOREIGN": true, "REFERENCES": true,
	"UNIQUE": true, "CHECK": true, "DEFAULT": true, "CASCADE": true,
	"WITH": true, "RECURSIVE": true, "DISTINCT": true, "TRUE": true, "FALSE": true,
	"OVER": true, "PARTITION": true, "ROWS": true, "RANGE": true, "UNBOUNDED": true,
	"PRECEDING": true, "FOLLOWING": true, "CURRENT": true, "ROW": true,
	"RETURNING": true, "COALESCE": true, "NULLIF": true, "CAST": true,
	"MERGE": true, "MATCHED": true, "MATERIALIZED": true, "REFRESH": true,
	"ROLLUP": true, "CUBE": true, "GROUPING": true, "SETS": true,
}

// KeywordCaseRule (L007) enforces consistent case for SQL keywords.
//
// Inconsistent keyword casing reduces readability and looks unprofessional. This
// rule detects keywords that don't match the configured case style and supports
// automatic conversion to the preferred style.
//
// Rule ID: L007
// Severity: Warning
// Auto-fix: Supported
//
// Example violation (CaseUpper style):
//
//	select * from users where active = true  <- Lowercase keywords (violation)
//
// Fixed output:
//
//	SELECT * FROM users WHERE active = true  <- Uppercase keywords
//
// The rule works on the tokenizer's token stream, not on raw text, so only
// unquoted keyword tokens in keyword position are candidates. It never reports
// or rewrites:
//   - comments, string literals and dollar-quoted bodies
//   - quoted identifiers ("x", `x`, [x]) and bind names (:offset, @rows, $1)
//   - qualified names (t.rows), aliases after AS, and non-reserved words used
//     as plain column names (SELECT table, partition, rows FROM ...)
//   - function names spelled like keywords (range(), nullIf()) in ClickHouse,
//     whose function and column names are case-sensitive
//
// Identifiers (table names, column names) are never modified. The rule needs a
// SQL text that tokenizes; text the tokenizer rejects yields no L007 findings
// (the syntax error is reported separately).
type KeywordCaseRule struct {
	linter.BaseRule
	preferredStyle CaseStyle
	dialect        sqlkeywords.SQLDialect
	host           models.HostSyntax
}

// NewKeywordCaseRule creates a new L007 rule instance.
//
// Parameters:
//   - preferredStyle: CaseUpper or CaseLower (defaults to CaseUpper if empty)
//
// Returns a configured KeywordCaseRule ready for use with the linter.
func NewKeywordCaseRule(preferredStyle CaseStyle) *KeywordCaseRule {
	if preferredStyle == "" {
		preferredStyle = CaseUpper // Default to uppercase
	}
	return &KeywordCaseRule{
		BaseRule: linter.NewBaseRule(
			"L007",
			"Keyword Case Consistency",
			"SQL keywords should use consistent case",
			linter.SeverityWarning,
			true, // Supports auto-fix
		),
		preferredStyle: preferredStyle,
	}
}

// WithDialect implements linter.DialectAware. It returns a copy of the rule
// that tokenizes with dialect (when it has to tokenize itself, in Fix and for
// contexts built without tokens) and applies the dialect's case rules:
// ClickHouse function and column names are case-sensitive and are left alone.
func (r *KeywordCaseRule) WithDialect(dialect sqlkeywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = dialect
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware: text that does not
// tokenize is not fixed.
func (r *KeywordCaseRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}

// keywordHit is one keyword token that is in keyword position.
type keywordHit struct {
	start, end int // byte offsets of the word in the source
	line, col  int // 1-based position of the word
}

// Check performs the keyword case consistency check on SQL content.
//
// Uses ctx.Tokens when the linter provided them and tokenizes ctx.SQL
// otherwise. Each unquoted keyword token in keyword position is compared with
// the preferred style.
//
// Returns a slice of violations (one per keyword not matching preferred case) and nil error.
func (r *KeywordCaseRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	toks := ctx.Tokens
	if toks == nil {
		own, ok := r.tokenize(ctx.SQL)
		if !ok {
			return violations, nil
		}
		toks = own
	}

	r.keywordHits(ctx.SQL, toks, func(h keywordHit) {
		text := ctx.SQL[h.start:h.end]
		expectedCase := r.convert(text)
		if text == expectedCase {
			return
		}
		violations = append(violations, linter.Violation{
			Rule:       r.ID(),
			RuleName:   r.Name(),
			Severity:   r.Severity(),
			Message:    "Keyword '" + text + "' should be " + string(r.preferredStyle) + "case: '" + expectedCase + "'",
			Location:   models.Location{Line: h.line, Column: h.col},
			Line:       ctx.GetLine(h.line),
			Suggestion: "Change '" + text + "' to '" + expectedCase + "'",
			CanAutoFix: true,
		})
	})

	return violations, nil
}

// convert returns word in the preferred case.
func (r *KeywordCaseRule) convert(word string) string {
	if r.preferredStyle == CaseUpper {
		return strings.ToUpper(word)
	}
	return strings.ToLower(word)
}

// tokenize tokenizes sql with the rule's dialect. ok is false when the text
// does not tokenize.
func (r *KeywordCaseRule) tokenize(sql string) ([]models.TokenWithSpan, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if r.dialect != "" && r.dialect != sqlkeywords.DialectUnknown {
		tkz.SetDialect(r.dialect)
	}
	tkz.SetHostSyntax(r.host)
	toks, err := tkz.TokenizeString(sql)
	if err != nil {
		return nil, false
	}
	return toks, true
}

// maxKeywordLen bounds the length of the ASCII entries of every word table
// (sqlKeywords, termEnd, termStart, ...); wordTable keys are this wide.
const maxKeywordLen = 16

// isSQLKeyword reports whether word, compared case-insensitively, is in
// sqlKeywords. Words containing non-ASCII bytes are never keywords (Unicode
// case folding would map e.g. U+017F to S).
func isSQLKeyword(word string) bool {
	_, ok := keywordEntry(word)
	return ok
}

// keywordEntry returns the wordTable entry of word when word, compared
// case-insensitively, is an ASCII word of sqlKeywords. Every key of sqlKeywords
// is at least two bytes long and starts with a letter (pinned by
// TestKeywordTableInvariant), so other tokens are rejected before folding.
func keywordEntry(word string) (*wordEntry, bool) {
	if len(word) < 2 || len(word) > maxKeywordLen {
		return nil, false
	}
	if f := word[0] | 0x20; f < 'a' || f > 'z' {
		return nil, false
	}
	k, ok := foldASCIIKey(word)
	if !ok {
		return nil, false
	}
	e := lookupWordKey(k, len(word))
	if e == nil || e.flags&inKeywords == 0 {
		return nil, false
	}
	return e, true
}

// wordFlags records which word tables an upper-case spelling belongs to.
type wordFlags uint8

const (
	inKeywords                 wordFlags = 1 << iota // sqlKeywords
	inTermEnd                                        // termEnd
	inTermStart                                      // termStart
	inAmbiguous                                      // ambiguousWords
	inClickhouseFunc                                 // clickhouseFuncWords
	inClickhouseStructural                           // clickhouseStructural
	inClickhouseTermStartPunct                       // clickhouseTermStartPunct
)

// wordKey is an upper-case ASCII word of at most maxKeywordLen bytes,
// zero-padded and packed little-endian.
type wordKey [2]uint64

// wordEntry is one slot of wordTable. An empty slot has n == 0. The entry
// holds no pointers: its upper-case spelling is wordNames[off:off+n], so the
// table adds nothing to the heap the GC scans (pkg/sql/parser
// TestInitHeapBudget).
type wordEntry struct {
	key   wordKey
	off   uint16 // offset of the spelling in wordNames
	n     uint8  // length of the spelling; 0 marks an empty slot
	flags wordFlags
}

// name returns the upper-case spelling of e, the key of the source tables.
func (e *wordEntry) name() string { return wordNames[e.off : int(e.off)+int(e.n)] }

// wordTableBits sizes wordTable; TestKeywordTableInvariant keeps its load
// factor at or below one half so probe sequences stay short.
const wordTableBits = 8

// wordTable is an open-addressing hash table, built once from the word tables
// above, that maps every upper-case word of those tables to its flags. Lookups
// fold the token to upper case into a fixed-width key on the stack and probe
// with an integer hash, so the per-token checks of L007 hash no strings and do
// not allocate. The maps stay the source of truth; the table is read-only after
// package initialization.
// wordNames holds the spellings of every wordTable entry back to back.
var wordTable, wordNames = buildWordTable()

func buildWordTable() (*[1 << wordTableBits]wordEntry, string) {
	sources := []struct {
		words map[string]bool
		flag  wordFlags
	}{
		{sqlKeywords, inKeywords},
		{termEnd, inTermEnd},
		{termStart, inTermStart},
		{ambiguousWords, inAmbiguous},
		{clickhouseFuncWords, inClickhouseFunc},
		{clickhouseStructural, inClickhouseStructural},
		{clickhouseTermStartPunct, inClickhouseTermStartPunct},
	}
	var t [1 << wordTableBits]wordEntry
	var names strings.Builder
	for _, src := range sources {
		// Sorted, so the layout (and the probe lengths) are the same every run.
		for _, w := range slices.Sorted(maps.Keys(src.words)) {
			if !src.words[w] {
				continue
			}
			k, ok := foldASCIIKey(w)
			if !ok || len(w) == 0 || len(w) > maxKeywordLen || w != strings.ToUpper(w) || names.Len()+len(w) > math.MaxUint16 {
				// Unreachable for the literal tables above (TestKeywordTableInvariant).
				continue
			}
			for i := wordHash(k, len(w)); ; i = (i + 1) & (len(t) - 1) {
				e := &t[i]
				if e.n == 0 {
					*e = wordEntry{key: k, off: uint16(names.Len()), n: uint8(len(w))}
					names.WriteString(w)
				}
				if e.key == k && int(e.n) == len(w) {
					e.flags |= src.flag
					break
				}
			}
		}
	}
	return &t, names.String()
}

// foldASCIIKey packs word, upper-cased, into a wordKey. ok is false when word
// is longer than maxKeywordLen or contains a non-ASCII byte.
func foldASCIIKey(word string) (wordKey, bool) {
	var buf [maxKeywordLen]byte
	if len(word) > maxKeywordLen {
		return wordKey{}, false
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c >= 0x80 {
			return wordKey{}, false
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	return wordKey{binary.LittleEndian.Uint64(buf[:8]), binary.LittleEndian.Uint64(buf[8:])}, true
}

// wordHash returns the home slot of a key of length n.
func wordHash(k wordKey, n int) int {
	h := (k[0] ^ k[1]*0x9E3779B97F4A7C15 ^ uint64(n)) * 0xBF58476D1CE4E5B9
	return int(h >> (64 - wordTableBits))
}

// lookupWordKey returns the entry of the n-byte word packed in k, or nil. The
// length check keeps words that differ only by trailing NUL bytes apart.
func lookupWordKey(k wordKey, n int) *wordEntry {
	for i := wordHash(k, n); ; i = (i + 1) & (len(wordTable) - 1) {
		e := &wordTable[i]
		if e.n == 0 {
			return nil
		}
		if e.key == k && int(e.n) == n {
			return e
		}
	}
}

// wordFlagsOf returns the flags of strings.ToUpper(s) in wordTable (zero when
// it is in no table), without allocating for ASCII s. Like a lookup of the
// upper-cased word in the source maps, it folds non-ASCII s with Unicode rules,
// so U+0131 (dotless i) in "lıke" matches LIKE.
func wordFlagsOf(s string) wordFlags {
	k, ok := foldASCIIKey(s)
	if !ok {
		if isASCIIWord(s) {
			return 0 // longer than every table word
		}
		u := strings.ToUpper(s)
		if k, ok = foldASCIIKey(u); !ok {
			return 0 // still non-ASCII or too long: no table word matches
		}
		s = u
	}
	if e := lookupWordKey(k, len(s)); e != nil {
		return e.flags
	}
	return 0
}

// wordIn reports whether strings.ToUpper(s) is a word of a table marked in
// flag (see wordFlagsOf).
func wordIn(s string, flag wordFlags) bool { return wordFlagsOf(s)&flag != 0 }

// hasSuffixFoldBY reports strings.HasSuffix(strings.ToUpper(s), "BY") without
// allocating for ASCII s.
func hasSuffixFoldBY(s string) bool {
	if !isASCIIWord(s) {
		return strings.HasSuffix(strings.ToUpper(s), "BY")
	}
	n := len(s)
	return n >= 2 && s[n-2]|0x20 == 'b' && s[n-1]|0x20 == 'y'
}

func isASCIIWord(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// IsKeywordWord reports whether word, compared case-insensitively, is one of
// the SQL keywords L007 tracks. It says nothing about whether a given use of
// the word is in keyword position.
func IsKeywordWord(word string) bool { return isSQLKeyword(word) }

// keywordHits calls emit, in source order, for every token of toks that is an
// unquoted keyword in keyword position. src is the text the tokens came from.
func (r *KeywordCaseRule) keywordHits(src string, toks []models.TokenWithSpan, emit func(keywordHit)) {
	lines := lineIndex{src: src, line: 1}
	for i := range toks {
		word := toks[i].Token.Value
		if strings.IndexByte(word, ' ') > 0 {
			// A compound keyword token such as "ORDER BY" or "INNER JOIN".
			compoundHits(src, &lines, &toks[i], emit)
			continue
		}
		kw, ok := keywordEntry(word)
		if !ok {
			continue
		}
		start := toks[i].Start
		if start.Line < 1 || start.Column < 1 || toks[i].End.Line != start.Line ||
			toks[i].End.Column-start.Column != len(word) {
			continue // spans more than the bare word: quoted or delimited
		}
		lineStart, ok := lines.start(start.Line)
		if !ok {
			continue
		}
		off := lineStart + start.Column - 1
		if off+len(word) > len(src) || src[off:off+len(word)] != word {
			continue
		}
		if !r.isKeywordRole(toks, i, kw) {
			continue
		}
		emit(keywordHit{start: off, end: off + len(word), line: start.Line, col: start.Column})
	}
}

// compoundHits emits each word of a compound keyword token (ORDER BY, INNER
// JOIN, ...) whose words are all tracked keywords. The words may be separated
// by any whitespace and comments in the source, so they are read from the
// token's span. The compound is skipped when the source does not spell exactly
// the token's words.
func compoundHits(src string, lines *lineIndex, tok *models.TokenWithSpan, emit func(keywordHit)) {
	nparts := 0
	for part := range strings.FieldsSeq(tok.Token.Value) {
		if !isSQLKeyword(part) {
			return
		}
		nparts++
	}
	from, ok := lines.offset(src, tok.Start)
	to, ok2 := lines.offset(src, tok.End)
	if !ok || !ok2 || from >= to {
		return
	}
	type run struct{ start, end int }
	var buf [4]run
	runs := buf[:0]
	for i := from; i < to; {
		c := src[i]
		switch {
		case c == '-' && i+1 < to && src[i+1] == '-':
			for i < to && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < to && src[i+1] == '*':
			end := strings.Index(src[i+2:to], "*/")
			if end < 0 {
				return
			}
			i += end + 4
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			j := i
			for j < to && (src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] == '_' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			runs = append(runs, run{i, j})
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		default:
			return // anything else means the span is not just the words
		}
	}
	if len(runs) != nparts {
		return
	}
	k := 0
	for part := range strings.FieldsSeq(tok.Token.Value) {
		if !strings.EqualFold(src[runs[k].start:runs[k].end], part) {
			return
		}
		k++
	}
	// Every run lies after tok.Start: count the line breaks up to each one.
	line, lineStart, at := tok.Start.Line, from-(tok.Start.Column-1), from
	for _, r := range runs {
		for ; at < r.start; at++ {
			if src[at] == '\n' {
				line++
				lineStart = at + 1
			}
		}
		emit(keywordHit{start: r.start, end: r.end, line: line, col: r.start - lineStart + 1})
	}
}

// lineIndex finds the byte offsets of lines of src. It moves forward from the
// last line it found, so lookups in source order scan src once without
// allocating; a lookup of an earlier line starts again at the top.
type lineIndex struct {
	src  string
	line int // 1-based line that starts at off
	off  int
}

// start returns the byte offset of the 1-based line. ok is false when src
// has fewer lines.
func (x *lineIndex) start(line int) (int, bool) {
	if line < 1 {
		return 0, false
	}
	if line < x.line {
		x.line, x.off = 1, 0
	}
	for x.line < line {
		k := strings.IndexByte(x.src[x.off:], '\n')
		if k < 0 {
			return 0, false
		}
		x.off += k + 1
		x.line++
	}
	return x.off, true
}

// offset converts a 1-based line and byte column to a byte offset in src.
func (x *lineIndex) offset(src string, loc models.Location) (int, bool) {
	if loc.Column < 1 {
		return 0, false
	}
	lineStart, ok := x.start(loc.Line)
	if !ok {
		return 0, false
	}
	off := lineStart + loc.Column - 1
	if off > len(src) {
		return 0, false
	}
	return off, true
}

// Fix converts the keywords in keyword position to the preferred case.
//
// The content is tokenized again (with the rule's dialect) and only the spans
// of keyword tokens in keyword position are rewritten, so comments, strings,
// quoted identifiers, bind names and identifiers that merely look like
// keywords are preserved byte for byte. The result tokenizes and parses to the
// same statements as the input apart from keyword case, and fixing it again
// changes nothing. Content that does not tokenize is returned unchanged.
//
// The fix is applied to all keywords regardless of the violations parameter,
// ensuring consistent case throughout the content (earlier rules' fixes may
// have moved the violations' positions).
//
// Returns the fixed content and nil error.
func (r *KeywordCaseRule) Fix(content string, _ []linter.Violation) (string, error) {
	return r.FixLines(content, func(int) bool { return true })
}

// FixLines implements linter.LineFixer.
func (r *KeywordCaseRule) FixLines(content string, include func(line int) bool) (string, error) {
	toks, ok := r.tokenize(content)
	if !ok {
		return content, nil
	}
	var out strings.Builder
	last := 0
	r.keywordHits(content, toks, func(h keywordHit) {
		word := content[h.start:h.end]
		fixed := r.convert(word)
		if fixed == word || !include(h.line) {
			return
		}
		if out.Len() == 0 {
			out.Grow(len(content))
		}
		out.WriteString(content[last:h.start])
		out.WriteString(fixed)
		last = h.end
	})
	if last == 0 {
		return content, nil
	}
	out.WriteString(content[last:])
	return out.String(), nil
}

// followsEnd are words and punctuation that, directly after a word, end a term:
// the word before them is an operand, not a keyword.
var termEnd = map[string]bool{
	",": true, ")": true, ";": true, "]": true, "}": true,
	"=": true, "<": true, ">": true, "<=": true, ">=": true, "<>": true, "!=": true,
	"+": true, "-": true, "/": true, "%": true, "%%": true, "||": true, "::": true,
	"FROM": true, "WHERE": true, "AND": true, "OR": true, "AS": true, "ASC": true,
	"DESC": true, "IS": true, "IN": true, "LIKE": true, "THEN": true, "ELSE": true,
	"END": true, "WHEN": true, "ON": true, "JOIN": true, "INNER": true, "LEFT": true,
	"RIGHT": true, "FULL": true, "CROSS": true, "NATURAL": true, "ORDER": true,
	"GROUP": true, "HAVING": true, "LIMIT": true, "UNION": true, "EXCEPT": true,
	"INTERSECT": true, "USING": true, "WINDOW": true,
}

// termStart are the keywords after which an operand (a column or alias name)
// can follow, in contrast with keywords that continue a construct (PRIMARY KEY,
// CURRENT ROW, CREATE TABLE).
var termStart = map[string]bool{
	"SELECT": true, "DISTINCT": true, "ALL": true, "WHERE": true, "AND": true,
	"OR": true, "NOT": true, "BY": true, "ON": true, "HAVING": true, "WHEN": true,
	"THEN": true, "ELSE": true, "CASE": true, "IN": true, "IS": true, "LIKE": true,
	"BETWEEN": true, "SET": true, "FROM": true, "JOIN": true, "USING": true,
}

// ambiguousWords are keywords of sqlKeywords that are usually also plain
// column or table names (system.parts has the columns table, partition, rows).
// They count as keywords only where the grammar expects one.
var ambiguousWords = map[string]bool{
	"TABLE": true, "INDEX": true, "VIEW": true, "KEY": true, "COLUMN": true,
	"ROW": true, "ROWS": true, "RANGE": true, "PARTITION": true, "CURRENT": true,
}

// clickhouseFuncWords are keyword-spelled words that ClickHouse calls as
// functions; its function names are case-sensitive.
var clickhouseFuncWords = map[string]bool{
	"LEFT": true, "RIGHT": true, "COALESCE": true, "NULLIF": true, "CAST": true,
	"RANGE": true, "ROW": true, "ROLLUP": true, "CUBE": true, "GROUPING": true,
}

// isBindSigil reports whether s is one of the characters that make the word
// right after them a bind or variable name (:offset, @rows, @@rows, $name,
// #temp).
func isBindSigil(s string) bool {
	switch s {
	case ":", "@", "@@", "$", "#":
		return true
	}
	return false
}

// isKeywordRole reports whether toks[i], an unquoted word of sqlKeywords whose
// wordTable entry is kw, is used as a keyword and not as an identifier,
// function name or bind name.
func (r *KeywordCaseRule) isKeywordRole(toks []models.TokenWithSpan, i int, kw *wordEntry) bool {
	upper := kw.name()
	var prev, next *models.TokenWithSpan
	if i > 0 {
		prev = &toks[i-1]
	}
	if i+1 < len(toks) && toks[i+1].Token.Type != models.TokenTypeEOF {
		next = &toks[i+1]
	}

	if prev != nil {
		pv := prev.Token.Value
		// Bind and variable names: the sigil touches the word.
		if isBindSigil(pv) && prev.End == toks[i].Start {
			return false
		}
		// Part of a qualified name: t.rows.
		if pv == "." {
			return false
		}
		// An alias: SELECT 1 AS rows. A query or CTE option still follows AS
		// as a keyword (AS SELECT, AS MATERIALIZED, AS NOT MATERIALIZED).
		if strings.EqualFold(pv, "AS") && prev.Token.Type != models.TokenTypeIdentifier {
			switch upper {
			case "SELECT", "WITH", "VALUES", "NOT", "RECURSIVE":
			case "MATERIALIZED":
				if r.dialect == sqlkeywords.DialectClickHouse && (next == nil || wordIn(next.Token.Value, inTermEnd)) {
					return false
				}
			case "TABLE":
				// CREATE TABLE t AS TABLE src; but "AS table," is an alias.
				if next == nil || wordIn(next.Token.Value, inTermEnd) {
					return false
				}
			default:
				return false
			}
		}
	}
	// A qualifier: rows.id.
	if next != nil && next.Token.Value == "." {
		return false
	}

	if r.dialect == sqlkeywords.DialectClickHouse && kw.flags&inClickhouseFunc != 0 &&
		next != nil && next.Token.Value == "(" {
		return false
	}

	if r.dialect == sqlkeywords.DialectClickHouse && r.clickhouseName(toks, i, kw, prev, next) {
		return false
	}

	if kw.flags&inAmbiguous != 0 {
		return !isOperandPosition(prev, next)
	}
	return true
}

// clickhouseStructural are words that are never plain column names: they
// always introduce or continue a clause or are literals.
var clickhouseStructural = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "AND": true, "OR": true, "NOT": true,
	"IN": true, "IS": true, "NULL": true, "LIKE": true, "BETWEEN": true, "EXISTS": true,
	"CASE": true, "WHEN": true, "THEN": true, "ELSE": true, "AS": true, "ON": true,
	"JOIN": true, "USING": true, "GROUP": true, "BY": true, "HAVING": true, "ORDER": true,
	"UNION": true, "EXCEPT": true, "INTERSECT": true, "INSERT": true, "INTO": true,
	"UPDATE": true, "DELETE": true, "CREATE": true, "DROP": true, "ALTER": true,
	"WITH": true, "DISTINCT": true, "TRUE": true, "FALSE": true, "LIMIT": true,
}

// clickhouseTermStartPunct are tokens after which a term (not a clause
// keyword) begins.
var clickhouseTermStartPunct = map[string]bool{
	",": true, "(": true, "=": true, "<": true, ">": true, "<=": true, ">=": true,
	"<>": true, "!=": true, "+": true, "-": true, "*": true, "/": true, "%": true, "%%": true,
	"||": true,
}

// clickhouseName reports whether the keyword-spelled word toks[i] is, in
// ClickHouse, a case-sensitive name: a column used as an operand (SELECT
// offset, end FROM t ORDER BY offset), the engine or index type that follows
// ENGINE = or TYPE (Join, Set, set(100)).
func (r *KeywordCaseRule) clickhouseName(toks []models.TokenWithSpan, i int, kw *wordEntry, prev, next *models.TokenWithSpan) bool {
	if prev != nil {
		pv := prev.Token.Value
		if strings.EqualFold(pv, "TYPE") {
			return true
		}
		if pv == "=" && i >= 2 && strings.EqualFold(toks[i-2].Token.Value, "ENGINE") {
			return true
		}
	}
	// A standalone argument is a column, as in sum(distinct).
	if prev != nil && next != nil && (kw.name() == "DISTINCT" || kw.name() == "ALL") &&
		(prev.Token.Type == models.TokenTypeLParen || prev.Token.Type == models.TokenTypeComma) &&
		(next.Token.Type == models.TokenTypeRParen || next.Token.Type == models.TokenTypeComma) {
		return true
	}
	if kw.flags&inClickhouseStructural != 0 {
		return false
	}
	// In rows * 2 the star follows an operand. SELECT ALL * is a quantifier.
	if next != nil && !wordIn(next.Token.Value, inTermEnd) && (next.Token.Type != models.TokenTypeMul || kw.name() == "ALL") {
		return false
	}
	if prev == nil {
		return false
	}
	pv := prev.Token.Value
	return wordFlagsOf(pv)&(inClickhouseTermStartPunct|inTermStart) != 0 || hasSuffixFoldBY(pv)
}

// isOperandPosition reports whether an ambiguous word between prev and next
// is a column or table name rather than a keyword.
func isOperandPosition(prev, next *models.TokenWithSpan) bool {
	nextEnds := next == nil || wordIn(next.Token.Value, inTermEnd)
	if !nextEnds {
		return false
	}
	if prev == nil {
		return false
	}
	if prev.Token.Type == models.TokenTypeNumber {
		return false // 5 ROWS, 1 PRECEDING
	}
	pv := prev.Token.Value
	if f := wordFlagsOf(pv); f&inKeywords != 0 && f&inTermStart == 0 {
		return false // PRIMARY KEY, CURRENT ROW, CREATE TABLE, ADD COLUMN
	}
	return true
}

// ParamNames implements linter.Configurable.
func (r *KeywordCaseRule) ParamNames() []string { return []string{"case"} }

// WithParams implements linter.Configurable.
func (r *KeywordCaseRule) WithParams(params map[string]any) (linter.Rule, error) {
	c := *r
	if err := linter.EnumParam(params, "case", &c.preferredStyle, CaseUpper, CaseLower); err != nil {
		return nil, err
	}
	return &c, nil
}
