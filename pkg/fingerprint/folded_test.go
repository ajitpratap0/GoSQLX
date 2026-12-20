// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFoldedLeavesOtherSyntax checks constructs that look like bind
// parameters or signs but are not: their folded normal form is the default one.
func TestFoldedLeavesOtherSyntax(t *testing.T) {
	cases := []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{"", "SELECT a % s FROM t"},
		{"", "SELECT a%s FROM t"},
		{"", "SELECT a %% b FROM t"},
		{keywords.DialectPostgreSQL, "SELECT arr[:n], arr[1:2] FROM t"},
		{keywords.DialectPostgreSQL, "SELECT data ? 'k' FROM t"},
		{keywords.DialectMySQL, `SELECT a FROM t WHERE x = :"name"`},
		{keywords.DialectSnowflake, "SELECT v:field, value:a, key:b FROM t"},
		{keywords.DialectSnowflake, "SELECT $1, $2 FROM @my_stage"},
		{keywords.DialectSnowflake, "SELECT a FROM t WHERE x = $var"},
		{keywords.DialectSQLServer, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE OUTPUT $action"},
		{keywords.DialectMySQL, "CREATE USER 'app'@'localhost'"},
		{keywords.DialectMySQL, "SELECT @@version, @@session.sql_mode"},
		{keywords.DialectOracle, "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := 1; INSERT INTO a VALUES (:NEW.id, :OLD.status); END"},
		{"", "INSERT INTO a VALUES (:NEW.id, :OLD.status)"},
		{"", "SELECT t.$1, t.$2 FROM t"},
		{"", "SELECT a FROM remote_table@prod_link WHERE b = 1"},
		{keywords.DialectOracle, "SELECT a FROM remote_table@prod_link WHERE b = 1"},
		{keywords.DialectSQLServer, "EXEC dbo.usp_archive @Before = 1"},
		// PostgreSQL and Redshift @ is the absolute-value operator:
		// PostgreSQL 17 returns 5 for SELECT @a over a column a = -5.
		{keywords.DialectPostgreSQL, "SELECT @a, @ b FROM t WHERE @c > 1"},
		{keywords.DialectRedshift, "SELECT @a FROM t WHERE @c > 1"},
		{"", "SELECT CAST(a AS DECIMAL(10, 2)) FROM t"},
		{"", "SELECT a FROM t"},
	}
	for _, c := range cases {
		if got, want := folded(t, c.sql, c.d), tokensNormal(t, c.sql, c.d); got != want {
			t.Errorf("%q %q: folded = %q, want default %q", c.d, c.sql, got, want)
		}
	}
}

// TestFoldedDefaultUnchanged pins that the default mode still keeps
// placeholder spelling and signs (folding is opt-in).
func TestFoldedDefaultUnchanged(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT a FROM t WHERE x = $1":       "SELECT a FROM t WHERE x = $1",
		"SELECT a FROM t WHERE x = :name":    "SELECT a FROM t WHERE x = :name",
		"SELECT a FROM t WHERE x = @p":       "SELECT a FROM t WHERE x = @p",
		"SELECT a FROM t WHERE x = %s":       "SELECT a FROM t WHERE x = % s",
		"SELECT a FROM t WHERE x = -1":       "SELECT a FROM t WHERE x = -?",
		"SELECT a FROM t WHERE x IN ($1,$2)": "SELECT a FROM t WHERE x IN ($1, $2)",
	} {
		if got := tokensNormal(t, sql, ""); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", sql, got, want)
		}
	}
}

// TestFoldedVersion checks the version-3 fingerprint format.
func TestFoldedVersion(t *testing.T) {
	sql := "SELECT a FROM t WHERE x = $1"
	n := folded(t, sql, "")
	fp, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(n))
	if want := fingerprint.VersionFoldedPrefix + hex.EncodeToString(h[:]); fp != want {
		t.Fatalf("fingerprint = %q, want %q", fp, want)
	}
	if fingerprint.VersionFoldedPrefix != "v3:" || fingerprint.VersionFolded != 3 {
		t.Fatalf("version = %d %q, want 3 v3:", fingerprint.VersionFolded, fingerprint.VersionFoldedPrefix)
	}
	if v := fingerprint.VersionOf(fp); v != fingerprint.VersionFolded {
		t.Fatalf("VersionOf(%q) = %d, want %d", fp, v, fingerprint.VersionFolded)
	}
	if _, err := fingerprint.NormalizeWithOptions("SELECT 1", fingerprint.Options{Mode: fingerprint.ModeFolded + 1}); err == nil {
		t.Fatal("mode past ModeFolded accepted")
	}
	if _, err := fingerprint.FingerprintWithOptions(" ; ", fingerprint.Options{Mode: fingerprint.ModeFolded}); err != fingerprint.ErrEmpty {
		t.Fatalf("empty input error = %v, want ErrEmpty", err)
	}
}

// TestFoldedCorpus runs the folded mode over the benchmark corpus: it fails
// on exactly the inputs the default mode fails on, it is idempotent, it never
// splits two statements that the default mode groups, and a statement with
// no bind parameter or signed number keeps its default normal form.
func TestFoldedCorpus(t *testing.T) {
	groups := map[string]string{}
	for _, s := range equivalenceCorpus(t) {
		for _, d := range []keywords.SQLDialect{"", corpusDialect(s)} {
			base, baseErr := fingerprint.NormalizeWithOptions(s.SQL, fingerprint.Options{Dialect: d})
			o := fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d}
			a, err := fingerprint.NormalizeWithOptions(s.SQL, o)
			if (err == nil) != (baseErr == nil) || (err != nil && err.Error() != baseErr.Error()) {
				t.Fatalf("%s dialect=%q: folded error %v, default error %v", s.Key(), d, err, baseErr)
			}
			if err != nil {
				continue
			}
			b, err := fingerprint.NormalizeWithOptions(a, o)
			if err != nil || a != b {
				t.Fatalf("%s dialect=%q: N=%q N(N)=%q error=%v", s.Key(), d, a, b, err)
			}
			key := string(d) + "\x00" + base
			if prev, ok := groups[key]; ok && prev != a {
				t.Fatalf("%s dialect=%q: default groups %q, folded splits it into %q and %q", s.Key(), d, base, prev, a)
			}
			groups[key] = a
			if !strings.ContainsAny(s.SQL, "?$:@%{-+") && a != base {
				t.Fatalf("%s dialect=%q: nothing to fold but folded %q != default %q", s.Key(), d, a, base)
			}
		}
	}
}

// TestFoldedFormatStable checks fingerprint(format(q)) == fingerprint(q) in
// the folded mode: for the placeholder and sign cases that the parser
// accepts, and for every corpus statement whose default fingerprint is
// already stable under formatting.
func TestFoldedFormatStable(t *testing.T) {
	var qs []struct {
		d   keywords.SQLDialect
		sql string
	}
	for _, s := range placeholderStyles {
		for _, d := range foldedDialects {
			qs = append(qs, struct {
				d   keywords.SQLDialect
				sql string
			}{d, styleSQL(s)})
		}
	}
	for _, sql := range []string{
		"SELECT a FROM t WHERE x = -1 AND y IN (-1, 2) AND z BETWEEN -5 AND +5",
		"SELECT a - 1, -a, a + -1, abs(-2.5) FROM t ORDER BY -1",
		"UPDATE t SET a = -1 WHERE id = $1",
	} {
		for _, d := range foldedDialects {
			qs = append(qs, struct {
				d   keywords.SQLDialect
				sql string
			}{d, sql})
		}
	}
	checked := 0
	fp := func(sql string, d keywords.SQLDialect) string {
		v, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
		if err != nil {
			t.Fatalf("%q %q: %v", d, sql, err)
		}
		return v
	}
	for _, q := range qs {
		f, err := gosqlx.FormatWithDialect(q.sql, gosqlx.DefaultFormatOptions(), q.d)
		if err != nil {
			continue
		}
		checked++
		if a, b := fp(q.sql, q.d), fp(f, q.d); a != b {
			t.Errorf("%q: fingerprint(%q) != fingerprint(format = %q)\n%s\n%s", q.d, q.sql, f,
				folded(t, q.sql, q.d), folded(t, f, q.d))
		}
	}
	if checked < 60 {
		t.Fatalf("only %d of %d cases formatted", checked, len(qs))
	}
	t.Logf("format-stable cases: %d of %d parse", checked, len(qs))

	stable := 0
	for _, s := range equivalenceCorpus(t) {
		f, err := formatEquivalenceCompact(s.SQL)
		if err != nil {
			continue
		}
		a, e1 := fingerprint.Normalize(s.SQL)
		b, e2 := fingerprint.Normalize(f)
		if e1 != nil || e2 != nil || a != b {
			continue
		}
		stable++
		if x, y := folded(t, s.SQL, ""), folded(t, f, ""); x != y {
			t.Errorf("%s: default normal form is format-stable but folded is not\n%s\n%s", s.Key(), x, y)
		}
	}
	if stable == 0 {
		t.Fatal("no corpus statement checked")
	}
}

// TestFoldedConcurrent runs the folded mode from many goroutines; under
// -race it catches shared state in the folding pass.
func TestFoldedConcurrent(t *testing.T) {
	var cases []struct {
		sql  string
		d    keywords.SQLDialect
		want string
	}
	for _, s := range placeholderStyles {
		for _, d := range foldedDialects {
			sql := styleSQL(s)
			cases = append(cases, struct {
				sql  string
				d    keywords.SQLDialect
				want string
			}{sql, d, folded(t, sql, d)})
		}
	}
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := range 16 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 200 {
				c := cases[(g*7+i)%len(cases)]
				got, err := fingerprint.NormalizeWithOptions(c.sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: c.d})
				if err != nil || got != c.want {
					select {
					case errs <- fmt.Sprintf("%q %q: got %q %v want %q", c.d, c.sql, got, err, c.want):
					default:
					}
					return
				}
				if i%3 == 0 {
					if _, err := fingerprint.Fingerprint(c.sql); err != nil {
						select {
						case errs <- err.Error():
						default:
						}
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
