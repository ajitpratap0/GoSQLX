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

package security

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The tests in this file prove that the hand-written word verifiers ScanSQL
// runs return exactly what the reference regexes return: the same leftmost
// match, as text and byte offset, for every pattern on every input.

// firstWordMatch finds pattern i's leftmost match in s the way
// detectWordPatterns does: occurrences of the leading word from wordMatcher,
// left to right, each verified in place.
func firstWordMatch(i int, s string) (start, stop int, ok bool) {
	for end, ids := range wordMatcher.hits(s) {
		if wordPatternsOf(ids)&(1<<i) == 0 {
			continue
		}
		if start, stop, ok := wordPatterns[i].word.verifyAt(s, end); ok {
			return start, stop, true
		}
	}
	return 0, 0, false
}

// checkVerifiersMatchRegex compares every pattern's verifier with its regex on s.
func checkVerifiersMatchRegex(t testing.TB, s string) {
	t.Helper()
	for i := range wordPatterns {
		p := &wordPatterns[i]
		start, stop, ok := firstWordMatch(i, s)
		loc := p.re.FindStringIndex(s)
		if (loc != nil) != ok || ok && (loc[0] != start || loc[1] != stop) {
			shown := s
			if len(shown) > 200 {
				shown = shown[:200] + "..."
			}
			t.Fatalf("%s on %q: verifier = (%d, %d, %v), regex = %v", p.re, shown, start, stop, ok, loc)
		}
	}
}

// checkVerifiersOnViews compares the verifiers with the regexes on every text
// view ScanSQL derives from s, since the verifiers run on each of them.
func checkVerifiersOnViews(t testing.TB, s string) {
	t.Helper()
	stripped := stripDollarQuotedStrings(s)
	checkVerifiersMatchRegex(t, s)
	if stripped != s {
		checkVerifiersMatchRegex(t, stripped)
	}
	for _, view := range commentViews(stripped) {
		checkVerifiersMatchRegex(t, view)
	}
}

// verifierSeeds returns inputs aimed at each verifier's edges: (?i) folding
// with U+017F and U+212A in every position, the exact [\s\v] class against
// NBSP and other Unicode spaces, ASCII \b next to word, non-word and
// non-ASCII bytes, invalid UTF-8, and overlapping occurrences.
func verifierSeeds() []string {
	befores := []string{"", " ", "x", "_", "1", ".", "(", "ſ", "\u212a", "é", "\xff", "\xc5", "\xe2\x84", "a\u00a0"}
	afters := []string{"", " ", "x", "_", "1", "(", "ſ", "\u212a", "é", "\xff", "\xbf", ";"}
	seps := []string{"", " ", "\t", "\n", "\v", "\f", "\r", " \v\t", "\u00a0", "\u2003", "\x85", "/**/", "--\n"}
	var seeds []string
	for i := range wordPatterns {
		v := wordPatterns[i].word
		for _, word := range foldVariants(v.word) {
			var tails []string
			switch v.tail {
			case tailBoundary:
				tails = []string{""}
			case tailParen:
				for _, sep := range seps {
					tails = append(tails, sep+"(", sep+"x(", sep)
				}
			case tailWord:
				for _, sep := range seps {
					for _, w2 := range foldVariants(v.word2) {
						tails = append(tails, sep+w2, sep+w2+"x", sep+"x"+w2)
					}
				}
			case tailNamedWord:
				names := []string{"s", "ſ", "\u212a", "stmt_1", "a.b", "é", "from", "x\u00a0y"}
				for _, sep := range seps {
					for _, name := range names {
						for _, w2 := range foldVariants(v.word2) {
							tails = append(tails, sep+name+sep+w2, sep+name+" "+w2+"_")
						}
					}
				}
			}
			// Every boundary context around a completed match, then every
			// tail in a fixed context.
			for _, b := range befores {
				for _, a := range afters {
					seeds = append(seeds, b+word+tailSample(v)+a)
				}
			}
			for _, tail := range tails {
				seeds = append(seeds, " "+word+tail, "x"+word+tail+"_", word+tail+"ſ")
			}
			// A failing occurrence followed by a matching one, and the reverse.
			seeds = append(seeds, "x"+word+" "+word+tailSample(v), word+tailSample(v)+" "+word+tailSample(v), word+word+tailSample(v))
		}
	}
	return seeds
}

// foldVariants returns w in lower case, upper case, alternating case, and with
// each s or k replaced by its non-ASCII simple-fold equivalent.
func foldVariants(w string) []string {
	if w == "" {
		return []string{""}
	}
	var alt strings.Builder
	for i := 0; i < len(w); i++ {
		c := w[i]
		if i%2 == 1 {
			c = byte(unicode.ToUpper(rune(c)))
		}
		alt.WriteByte(c)
	}
	out := []string{w, strings.ToUpper(w), alt.String()}
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case 's':
			out = append(out, w[:i]+"ſ"+w[i+1:])
		case 'k':
			out = append(out, w[:i]+"\u212a"+w[i+1:])
		}
	}
	all := strings.NewReplacer("s", "ſ", "k", "\u212a").Replace(w)
	if all != w {
		out = append(out, all, strings.ToUpper(all))
	}
	return out
}

// tailSample is a minimal text that completes a match after the leading word.
func tailSample(v wordVerifier) string {
	switch v.tail {
	case tailParen:
		return "("
	case tailWord:
		return " " + v.word2
	case tailNamedWord:
		return " s " + v.word2
	}
	return ""
}

// TestWordVerifier_PatternTable pins the shape of every production pattern:
// the expression generated from its description and the verifier's words.
func TestWordVerifier_PatternTable(t *testing.T) {
	NewScanner()
	want := []struct {
		expr, word, word2 string
		tail              wordTail
	}{
		{`(?i)\bSLEEP[\s\v]*\(`, "sleep", "", tailParen},
		{`(?i)\bWAITFOR[\s\v]+DELAY\b`, "waitfor", "delay", tailWord},
		{`(?i)\bpg_sleep[\s\v]*\(`, "pg_sleep", "", tailParen},
		{`(?i)\bBENCHMARK[\s\v]*\(`, "benchmark", "", tailParen},
		{`(?i)\bDBMS_LOCK\.SLEEP[\s\v]*\(`, "dbms_lock.sleep", "", tailParen},
		{`(?i)\bxp_cmdshell\b`, "xp_cmdshell", "", tailBoundary},
		{`(?i)\bLOAD_FILE[\s\v]*\(`, "load_file", "", tailParen},
		{`(?i)\bINTO[\s\v]+OUTFILE\b`, "into", "outfile", tailWord},
		{`(?i)\bINTO[\s\v]+DUMPFILE\b`, "into", "dumpfile", tailWord},
		{`(?i)\bUTL_HTTP\b`, "utl_http", "", tailBoundary},
		{`(?i)\bDBMS_LDAP\b`, "dbms_ldap", "", tailBoundary},
		{`(?i)\bEXEC[\s\v]+master\b`, "exec", "master", tailWord},
		{`(?i)\bsp_oacreate\b`, "sp_oacreate", "", tailBoundary},
		{`(?i)\bEXEC[\s\v]*\(`, "exec", "", tailParen},
		{`(?i)\bEXECUTE[\s\v]+IMMEDIATE\b`, "execute", "immediate", tailWord},
		{`(?i)\bsp_executesql\b`, "sp_executesql", "", tailBoundary},
		{`(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`, "prepare", "from", tailNamedWord},
	}
	if len(wordPatterns) != len(want) {
		t.Fatalf("got %d word patterns, want %d", len(wordPatterns), len(want))
	}
	for i, w := range want {
		p := wordPatterns[i]
		if p.re.String() != w.expr || p.word.word != w.word || p.word.word2 != w.word2 || p.word.tail != w.tail {
			t.Errorf("pattern %d = %s %+v, want %s %+v", i, p.re, p.word, w.expr, w)
		}
	}
}

// TestWordVerifier_Cases checks representative matches and non-matches,
// including the Unicode, whitespace and boundary cases where a hand-written
// matcher would most easily diverge from Go's regexp.
func TestWordVerifier_Cases(t *testing.T) {
	NewScanner()
	tests := []struct {
		in, want string // want is the expected match of the pattern named by expr
		expr     string
	}{
		{"SELECT SLEEP(5)", "SLEEP(", `(?i)\bSLEEP[\s\v]*\(`},
		{"select sleep \v\t(5)", "sleep \v\t(", `(?i)\bSLEEP[\s\v]*\(`},
		{"select sleep\u00a0(5)", "", `(?i)\bSLEEP[\s\v]*\(`},
		{"select sleepy(5)", "", `(?i)\bSLEEP[\s\v]*\(`},
		{"select pg_sleep(5)", "", `(?i)\bSLEEP[\s\v]*\(`},
		{"select ſleep(5)", "", `(?i)\bSLEEP[\s\v]*\(`},        // \b needs a word byte before ſ
		{"select xſleep(5)", "ſleep(", `(?i)\bSLEEP[\s\v]*\(`}, // ... and finds one
		{"select _ſleep(5)", "ſleep(", `(?i)\bSLEEP[\s\v]*\(`},
		{"select éſleep(5)", "", `(?i)\bSLEEP[\s\v]*\(`},
		{"x sleepy sleep (1)", "sleep (", `(?i)\bSLEEP[\s\v]*\(`},
		{"BENCHMAR\u212a(1,1)", "BENCHMAR\u212a(", `(?i)\bBENCHMARK[\s\v]*\(`},
		{"dbms_lock.ſleep(1)", "dbms_lock.ſleep(", `(?i)\bDBMS_LOCK\.SLEEP[\s\v]*\(`},
		{"dbms_lockxsleep(1)", "", `(?i)\bDBMS_LOCK\.SLEEP[\s\v]*\(`},
		{"; WAITFOR\vDELAY '0:0:5'", "WAITFOR\vDELAY", `(?i)\bWAITFOR[\s\v]+DELAY\b`},
		{"; WAITFOR DELAYED", "", `(?i)\bWAITFOR[\s\v]+DELAY\b`},
		{"; WAITFORDELAY", "", `(?i)\bWAITFOR[\s\v]+DELAY\b`},
		{"EXEC xp_cmdshellſ", "xp_cmdshell", `(?i)\bxp_cmdshell\b`},
		{"EXEC xp_cmdshell_", "", `(?i)\bxp_cmdshell\b`},
		{"EXEC master..xp_cmdshell 'dir'", "xp_cmdshell", `(?i)\bxp_cmdshell\b`},
		{"EXEC master..xp_cmdshell 'dir'", "EXEC master", `(?i)\bEXEC[\s\v]+master\b`},
		{"EXEC maſter", "EXEC maſter", `(?i)\bEXEC[\s\v]+master\b`},
		{"EXECUTE(@sql)", "", `(?i)\bEXEC[\s\v]*\(`},
		{"EXECUTE(@sql) EXEC (@x)", "EXEC (", `(?i)\bEXEC[\s\v]*\(`},
		{"x INTO  OUTFILE '/tmp/x'", "INTO  OUTFILE", `(?i)\bINTO[\s\v]+OUTFILE\b`},
		{"x INTO DUMPFILE '/tmp/x'", "INTO DUMPFILE", `(?i)\bINTO[\s\v]+DUMPFILE\b`},
		{"PREPARE stmt FROM 'x'", "PREPARE stmt FROM", `(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`},
		{"PREPARE ſ\u212a FROM 'x'", "PREPARE ſ\u212a FROM", `(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`},
		{"PREPARE a.b FROM 'x'", "", `(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`},
		{"PREPARE from FROM 'x'", "PREPARE from FROM", `(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`},
		{"PREPARE s FROMAGE", "", `(?i)\bPREPARE[\s\v]+\w+[\s\v]+FROM\b`},
		{"ſp_executesql", "", `(?i)\bsp_executesql\b`},
		{"1ſp_executesql N'x'", "ſp_executesql", `(?i)\bsp_executesql\b`},
	}
	for _, tt := range tests {
		i := -1
		for j := range wordPatterns {
			if wordPatterns[j].re.String() == tt.expr {
				i = j
				break
			}
		}
		if i < 0 {
			t.Fatalf("no pattern %s", tt.expr)
		}
		got := ""
		if start, stop, ok := firstWordMatch(i, tt.in); ok {
			got = tt.in[start:stop]
		}
		if got != tt.want {
			t.Errorf("%s on %q = %q, want %q", tt.expr, tt.in, got, tt.want)
		}
		checkVerifiersMatchRegex(t, tt.in)
	}
}

// TestWordVerifier_MatchesRegexOnSeeds runs the generated edge cases.
func TestWordVerifier_MatchesRegexOnSeeds(t *testing.T) {
	NewScanner()
	seeds := verifierSeeds()
	for i, s := range seeds {
		if raceEnabled && i%8 != 0 {
			continue
		}
		checkVerifiersMatchRegex(t, s)
	}
}

// TestWordVerifier_MatchesRegexOnCorpus runs the repository SQL corpus, the
// fuzz and guard seeds and the review payloads, each in every text view.
func TestWordVerifier_MatchesRegexOnCorpus(t *testing.T) {
	NewScanner()
	corpus := equivalenceCorpus(t)
	corpus = append(corpus, scanSQLGuardSeeds...)
	corpus = append(corpus, reviewPayloads...)
	for i, s := range corpus {
		if raceEnabled && (i%4 != 0 || len(s) > 16<<10) {
			continue
		}
		checkVerifiersOnViews(t, s)
	}
}

// TestWordMatcher_HitsExact checks that hits reports every occurrence of every
// leading word, compared with an oracle that decodes runes and folds them with
// unicode.SimpleFold.
func TestWordMatcher_HitsExact(t *testing.T) {
	NewScanner()
	for _, s := range verifierSeeds() {
		checkHits(t, s)
	}
	for _, s := range scanSQLGuardSeeds {
		checkHits(t, s)
	}
}

func checkHits(t testing.TB, s string) {
	t.Helper()
	want := map[int]litSet{}
	for i := 0; i < len(s); i++ {
		for id, lit := range wordMatcher.lits {
			if end, ok := naiveFoldedPrefix(s[i:], lit); ok {
				set := want[i+end]
				set.add(id)
				want[i+end] = set
			}
		}
	}
	got := map[int]litSet{}
	last := -1
	for end, ids := range wordMatcher.hits(s) {
		if end <= last {
			t.Fatalf("hits(%q): offset %d after %d", s, end, last)
		}
		last = end
		got[end] = ids
	}
	if len(got) != len(want) {
		t.Fatalf("hits(%q) = %v, want %v", s, got, want)
	}
	for end, ids := range want {
		if got[end] != ids {
			t.Fatalf("hits(%q) at %d = %x, want %x", s, end, got[end], ids)
		}
	}
}

// naiveFoldedPrefix reports the byte length of the prefix of s that matches
// lit rune by rune under Unicode simple case folding.
func naiveFoldedPrefix(s, lit string) (int, bool) {
	n := 0
	for _, c := range lit {
		r, size := utf8.DecodeRuneInString(s[n:])
		if size == 0 || !sameFold(r, c) {
			return 0, false
		}
		n += size
	}
	return n, true
}

func sameFold(r, c rune) bool {
	if r == c {
		return true
	}
	for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
		if f == r {
			return true
		}
	}
	return false
}

// FuzzWordVerifier compares every verifier with its regex on arbitrary input,
// seeded with the corpus, the generated edge cases and the scanner seeds.
func FuzzWordVerifier(f *testing.F) {
	NewScanner()
	for _, s := range verifierSeeds() {
		f.Add(s)
	}
	for _, s := range scanSQLGuardSeeds {
		f.Add(s)
	}
	for _, s := range reviewPayloads {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		checkVerifiersMatchRegex(t, s)
		checkHits(t, s)
	})
}
