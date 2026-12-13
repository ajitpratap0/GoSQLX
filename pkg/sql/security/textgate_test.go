// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The gate skips the token analysis only when no finding is possible.
func TestNeedsTextAnalysis(t *testing.T) {
	patternsOnce.Do(initPatterns)
	need := []string{
		"SELECT 1; SELECT 2",
		"SELECT * FROM u -- c",
		"SELECT * FROM u /* c */",
		"SELECT * FROM u # c",
		`SELECT 'a\'b'`,
		"SELECT a FROM t UNION SELECT b FROM u",
		"SELECT * FROM u WHERE a = 1 OR b = 2",
		"SELECT * FROM u WHERE a='x'or'1'='1'",
		"SELECT * FROM u WHERE a = 1 || 1",
		"SELECT * FROM u WHERE$OR 1=1",
		"SELECT * FROM u WHERE 1=1",
		"SELECT * FROM u WHERE (1)=(1)",
		"SELECT * FROM u WHERE -1 < 0",
		"SELECT * FROM u WHERE 'a' = 'a'",
		"SELECT * FROM u WHERE id = id",
		"SELECT * FROM u WHERE t.id = T.ID",
		"SELECT * FROM u WHERE t . id = t.id",
		"SELECT * FROM u WHERE id = \"id\"",
		"SELECT * FROM u WHERE TRUE",
		"SELECT * FROM u WHERE NULL IS NULL",
		"SELECT * FROM u WHERE @a = @a",
		"SELECT * FROM u WHERE N'a' = N'a'",
		"SELECT a FROM u GROUP BY a HAVING 2 > 1",
		"SELECT * FROM u QUALIFY 1 = 1",
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT * FROM url ('http://x')",
		"SELECT * FROM $url('http://x')",
		"SELECT ascii(x) FROM u",
		"BEGIN\n/\nDROP TABLE x",
	}
	for _, sql := range need {
		if !needsTextAnalysis(sql, literalMatcher.scan(sql)) {
			t.Errorf("needsTextAnalysis(%q) = false, want true", sql)
		}
	}
	skip := []string{
		"SELECT id, name FROM users WHERE id = ? AND status = ?",
		"SELECT id, name FROM users WHERE id = $1 AND status = $2",
		"SELECT o.id FROM orders o JOIN users u ON u.id = o.user_id WHERE u.email = @email ORDER BY o.created_at DESC",
		"INSERT INTO orders (user_id, total) VALUES (:p1, :p2)",
		"UPDATE accounts SET status = ? WHERE id = ? AND balance >= ?",
		"DELETE FROM sessions WHERE token = ? AND expires_at < ?",
		"SELECT * FROM t WHERE active = true ORDER BY created_at",
		"SELECT * FROM t WHERE name LIKE ? AND x IS NULL",
		"SELECT count(*) FROM records WHERE author = 'x'",
		"SELECT a / b FROM t",
	}
	for _, sql := range skip {
		if needsTextAnalysis(sql, literalMatcher.scan(sql)) {
			t.Errorf("needsTextAnalysis(%q) = true, want false (gate too wide)", sql)
		}
	}
}

// TestTextShortcutsEquivalence fuzzes inputs built from the words and bytes the
// gate and the comment-view skip look at, and checks that ScanSQL (with both
// shortcuts) returns exactly what the reference path (without them) returns.
func TestTextShortcutsEquivalence(t *testing.T) {
	alphabet := []string{
		"OR", "or", "Or", "WHERE", "where", "HAVING", "QUALIFY", "PREWHERE", "AND", "NOT",
		"1", "2", "=", "<", "!=", "id", "t.id", "T.ID", " ", "  ", "\n", "\t", "/", "/*", "*/",
		"--", "-- ", "#", "\\", "'", "\"", "`", "[", "]", "(", ")", ";", "$", "@", ":", "?",
		"UNION", "SELECT ", " FROM t ", "url", "ord", "ascii", "sleep", "pg_read_file",
		"TRUE", "NULL", "IS", "ſ", ".", "||", "DELETE", "BEGIN", "END", "x", "N'", "E'",
	}
	cases := 100000
	if testing.Short() || raceEnabled {
		cases = 10000
	}
	s := NewScanner()
	const shards = 4
	for shard := range shards {
		t.Run(strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(uint64(500+shard), 7))
			for i := shard; i < cases; i += shards {
				var b strings.Builder
				if i%2 == 0 {
					b.WriteString("SELECT * FROM t WHERE ")
				}
				for n := 1 + rng.IntN(16); n > 0; n-- {
					b.WriteString(alphabet[rng.IntN(len(alphabet))])
				}
				sql := b.String()
				if got, want := s.scanSQL(sql, true), s.scanSQL(sql, false); !reflect.DeepEqual(got, want) {
					t.Fatalf("shortcut mismatch for %q:\n got: %+v\nwant: %+v", sql, got, want)
				}
			}
		})
	}
}

// FuzzScanSQLShortcuts checks the analysis gate and the comment-view skip
// against the reference path on arbitrary input.
func FuzzScanSQLShortcuts(f *testing.F) {
	for _, sql := range scanSQLGuardSeeds {
		f.Add(sql)
	}
	f.Add("SELECT * FROM u WHERE id = id")
	f.Add("SELECT * FROM u WHERE x = 1 -- c\nOR 1=1")
	f.Add("SELECT [a /* [ */ ] FROM t")
	s := NewScanner()
	f.Fuzz(func(t *testing.T, sql string) {
		if got, want := s.scanSQL(sql, true), s.scanSQL(sql, false); !reflect.DeepEqual(got, want) {
			t.Fatalf("shortcut mismatch for %q:\n got: %+v\nwant: %+v", sql, got, want)
		}
	})
}

// A clean one-line query allocates only the result, as on origin/main.
func TestScanSQLOneLineAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts differ under the race detector")
	}
	s := NewScanner()
	for _, sql := range []string{
		"SELECT id, name, email FROM users WHERE active = true ORDER BY created_at DESC",
		"SELECT id, name FROM users WHERE id = ? AND status = ?",
		"UPDATE accounts SET status = @status WHERE id = @id AND balance >= @amount",
	} {
		if n := testing.AllocsPerRun(50, func() { s.ScanSQL(sql) }); n > 1 {
			t.Errorf("ScanSQL(%q): %v allocations, want 1", sql, n)
		}
	}
}
