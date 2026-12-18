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
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded deterministic test corpus
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
)

// refStripDollarQuotedStrings is the former implementation, kept as the
// reference: it steps all 32 interpretations on every byte.
func refStripDollarQuotedStrings(sql string) string {
	if strings.IndexByte(sql, '$') < 0 || !refHasDollarOpener(sql) {
		return sql
	}
	var states [32]sqlLexState
	refResetDollarStates(&states)
	var out strings.Builder
	start := 0
	for i := 0; i < len(sql); i++ {
		code := true
		for j := range states {
			code = code && states[j].code()
		}
		if code && sql[i] == '$' && (i == 0 || !identifierByte(sql[i-1])) {
			if end := dollarTagEnd(sql, i); end != 0 {
				tag := sql[i:end]
				closeAt := strings.Index(sql[end:], tag)
				if closeAt < 0 {
					break
				}
				if start == 0 {
					out.Grow(len(sql))
				}
				out.WriteString(sql[start:end])
				refWriteBlank(&out, sql[end:end+closeAt])
				out.WriteString(tag)
				i = end + closeAt + len(tag) - 1
				start = i + 1
				refResetDollarStates(&states)
				continue
			}
		}
		for j := range states {
			states[j].step(sql, i, j&1 != 0, j&2 != 0, j&8 != 0, j&4 != 0)
		}
	}
	if start == 0 {
		return sql
	}
	out.WriteString(sql[start:])
	return out.String()
}

func refResetDollarStates(states *[32]sqlLexState) {
	for j := range states {
		states[j] = sqlLexState{eOnly: j&16 != 0}
	}
}

func refHasDollarOpener(sql string) bool {
	for i := strings.IndexByte(sql, '$'); i >= 0; {
		if (i == 0 || !identifierByte(sql[i-1])) && dollarTagEnd(sql, i) != 0 {
			return true
		}
		j := strings.IndexByte(sql[i+1:], '$')
		if j < 0 {
			return false
		}
		i += 1 + j
	}
	return false
}

func refWriteBlank(out *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			out.WriteByte(s[i])
		} else {
			out.WriteByte(' ')
		}
	}
}

// lexFragments are the byte sequences every lexer dimension reacts to, plus
// dollar openers and filler, so random concatenations cross every dimension.
var lexFragments = []string{
	"'", `"`, "`", "[", "]", "]]", `\`, `\'`, "E'", "e'", "xE'", "#", "--", "-- ", "--x", "--\n",
	"/*", "*/", "/*/", "/*!", "/*!500", "/*M!1", "/*m!", "/**/", "*", "/", "-",
	"$$", "$a$", "$A_1$", "$1", "a$", "$", "$tag$", "\n", "\r", " ", "\t", "x", "1", "UNION", ";DROP TABLE t",
	"''", `""`, "``", "\xff", "名",
}

// lexEquivalenceCorpus collects the inputs the differential tests compare on:
// the benchmark/golden corpus (including excluded statements), large scripts,
// the prefilter equivalence corpus (repository testdata, fuzz seeds and
// obfuscations), the security payload corpora and random fragment mixes.
func lexEquivalenceCorpus(t testing.TB) []string {
	t.Helper()
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	var corpus []string
	for _, st := range append(set.All(), set.Excluded()...) {
		corpus = append(corpus, st.SQL)
	}
	for _, d := range benchcorpus.Dialects() {
		if rw := set.RealWorld(d); len(rw) > 0 {
			corpus = append(corpus, benchcorpus.Script(rw, 64<<10).SQL)
		}
	}
	corpus = append(corpus, equivalenceCorpus(t)...)
	corpus = append(corpus, reviewPayloads...)
	corpus = append(corpus, scanSQLGuardSeeds...)
	for _, tt := range append(wpPCommentBypasses(), wpPRound2Bypasses()...) {
		corpus = append(corpus, tt.sql)
	}
	corpus = append(corpus, lexFragments...)
	rng := rand.New(rand.NewPCG(1, 2))
	n := 20000
	if testing.Short() || raceEnabled {
		n = 4000
	}
	var b strings.Builder
	for range n {
		b.Reset()
		for range 1 + rng.IntN(16) {
			b.WriteString(lexFragments[rng.IntN(len(lexFragments))])
		}
		corpus = append(corpus, b.String())
	}
	return corpus
}

func TestStripDollarQuotedStringsMatchesReference(t *testing.T) {
	stripped := 0
	for _, sql := range lexEquivalenceCorpus(t) {
		got, want := stripDollarQuotedStrings(sql), refStripDollarQuotedStrings(sql)
		if got != want {
			t.Fatalf("stripDollarQuotedStrings(%q)\n got %q\nwant %q", sql, got, want)
		}
		if want != sql {
			stripped++
		}
	}
	if stripped == 0 {
		t.Fatal("corpus never strips a dollar quote; the comparison is vacuous")
	}
}

// TestLexDimensionsGateEveryInterpretation checks the mask rule directly: with
// every dimension forced on, the reduced lanes equal the full product.
func TestLexDimensionsGateEveryInterpretation(t *testing.T) {
	all := dimEscapes | dimBrackets | dimHash | dimEOnly | dimNested
	for _, tt := range []struct {
		sql  string
		want uint8
	}{
		{"SELECT 1", 0},
		{`SELECT '\'`, dimEscapes},
		{`SELECT E'\'`, dimEscapes | dimEOnly},
		{"SELECT E'x'", 0},
		{"SELECT [a]", dimBrackets},
		{"SELECT 1 # x", dimHash},
		{"SELECT /* x */", 0},
		{"SELECT /*/", 0},
		{"SELECT /* /* */ */", dimNested},
		{"SELECT /*/*", dimNested},
	} {
		if got := lexDimensions(tt.sql, all); got != tt.want {
			t.Errorf("lexDimensions(%q) = %06b, want %06b", tt.sql, got, tt.want)
		}
	}
	if got := lexDimensions("1--1", dimMySQLDash); got != dimMySQLDash {
		t.Errorf("lexDimensions(1--1, mysqlDash) = %06b", got)
	}
	if got := lexDimensions("1--1", all); got&dimMySQLDash != 0 {
		t.Errorf("lexDimensions returned an unrequested dimension: %06b", got)
	}
	var n int
	for mode := range lexModes(all) {
		if mode&(dimEscapes|dimEOnly) == dimEscapes|dimEOnly {
			t.Errorf("lexModes yielded escapes with E-only escapes: %06b", mode)
		}
		n++
	}
	if n != 24 {
		t.Errorf("lexModes(all) yielded %d modes, want 24", n)
	}
}

func FuzzStripDollarQuotedStringsEquivalence(f *testing.F) {
	for _, seed := range lexFragments {
		f.Add(seed)
	}
	for _, seed := range []string{
		"$$raw$$", "'a\\' $x$", `SELECT E'\'', 'a\' $x$'; DROP TABLE users; SELECT '$x$'`,
		"SELECT [a $x$ ]; DROP TABLE users; SELECT 1 AS [$x$]",
		"SELECT 1 /* outer /* inner */ $tag$ outer */; DROP TABLE t; $tag$",
		"SELECT 1 # $tag$\n; DROP TABLE t; $tag$",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		if got, want := stripDollarQuotedStrings(sql), refStripDollarQuotedStrings(sql); got != want {
			t.Fatalf("stripDollarQuotedStrings(%q)\n got %q\nwant %q", sql, got, want)
		}
	})
}
