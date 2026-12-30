// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// gateDialects is prefilterDialects plus BigQuery, the third source dialect
// that reads "text" as a string.
func gateDialects() []keywords.SQLDialect {
	return append(prefilterDialects(), keywords.DialectBigQuery)
}

// gateSQL exercises the translateSource prefilter: "text" in value, name and
// sort-key positions, the Unicode quote delimiters the tokenizer reads as ",
// and sources with neither (where the walk is skipped).
var gateSQL = []string{
	`SELECT "text" FROM t`,
	`SELECT a FROM t WHERE b = "x" AND c = 'y'`,
	`SELECT a FROM t ORDER BY "x"`,
	`SELECT a FROM t GROUP BY "x"`,
	`UPDATE t SET a = "x" WHERE b = 1`,
	`INSERT INTO t (a, b) VALUES ("x", 'y')`,
	"SELECT “text” FROM t",
	"SELECT a FROM t WHERE b = “x”",
	"SELECT a FROM t ORDER BY “x”",
	"SELECT «x» FROM t",
	"SELECT ‘a’ FROM t",
	"SELECT café FROM t",
	"SELECT `a`, b FROM `t` WHERE c = 'it''s' ORDER BY 1",
	"SELECT a + 1, CONCAT(b, 'x') FROM t WHERE d IN (1, 2) GROUP BY a ORDER BY a DESC LIMIT 5",
	"SELECT 1",
}

// TestTranslateSourceGateEquivalence pins the translateSource prefilter to
// the unfiltered reference path (output and error text) for every ordered
// pair of gateDialects.
func TestTranslateSourceGateEquivalence(t *testing.T) {
	forEachDialectPair(t, "pairs", gateDialects(), func(t *testing.T, _, _ int, from, to keywords.SQLDialect) {
		for _, sql := range gateSQL {
			checkPrefilterEquivalent(t, sql, from, to)
		}
	})
}

// TestTranslateSourceGateCases pins the translation the gate must not skip:
// a MySQL "text" and a Unicode-quoted string are string literals in
// PostgreSQL output, and a constant sort key is refused, with the prefilter
// on.
func TestTranslateSourceGateCases(t *testing.T) {
	cases := []struct {
		from     keywords.SQLDialect
		sql      string
		want     string
		wantErr  string
		needWalk bool
	}{
		{keywords.DialectMySQL, `SELECT "text" FROM t`, "SELECT 'text' FROM t", "", true},
		{keywords.DialectMariaDB, `SELECT a FROM t WHERE b = "x"`, "SELECT a FROM t WHERE b = 'x'", "", true},
		{keywords.DialectBigQuery, `SELECT "text" FROM t`, "SELECT 'text' FROM t", "", true},
		{keywords.DialectMySQL, "SELECT “text” FROM t", "SELECT 'text' FROM t", "", true},
		{keywords.DialectMySQL, "SELECT «x» FROM t", "SELECT 'x' FROM t", "", true},
		{keywords.DialectMySQL, "SELECT a FROM t ORDER BY “x”", "",
			`rewrite: double-quoted string "x" as an ORDER BY / GROUP BY key is not supported in postgresql`, true},
		{keywords.DialectMySQL, "SELECT `a` FROM t WHERE b = 'x'", "SELECT a FROM t WHERE b = 'x'", "", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.from)+"/"+tc.sql, func(t *testing.T) {
			if got := translateSourceNeeded(tc.sql, scanSource(tc.sql), tc.from); got != tc.needWalk {
				t.Fatalf("translateSourceNeeded = %v, want %v", got, tc.needWalk)
			}
			out, err := transpile(tc.sql, tc.from, keywords.DialectPostgreSQL, true)
			if tc.wantErr != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want prefix %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || out != tc.want {
				t.Fatalf("got (%q, %v), want %q", out, err, tc.want)
			}
		})
	}
}

// TestTranslateSourceNeeded checks the gate keeps the walk for every source
// that is not MySQL, MariaDB or BigQuery, and skips it for the benchmark's
// MySQL medium statement (no " and ASCII only).
func TestTranslateSourceNeeded(t *testing.T) {
	plain := fmt.Sprintf(benchMediumBodyGate, "a ^ b, ", " LIMIT 10")
	for _, from := range gateDialects() {
		want := !stringDoubleQuotes(from)
		if got := translateSourceNeeded(plain, scanSource(plain), from); got != want {
			t.Errorf("%s: translateSourceNeeded(plain) = %v, want %v", from, got, want)
		}
		for _, sql := range []string{`SELECT "a"`, "SELECT “a”", "SELECT \x80"} {
			if !translateSourceNeeded(sql, scanSource(sql), from) {
				t.Errorf("%s: translateSourceNeeded(%q) = false", from, sql)
			}
		}
	}
	for _, from := range []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectSQLServer} {
		if !translateSourceNeeded("SELECT 1", scanSource("SELECT 1"), from) {
			t.Errorf("%s: translateSourceNeeded must keep the walk", from)
		}
	}
}

// benchMediumBodyGate mirrors benchMediumBody (bench_matrix_test.go is an
// external test package).
const benchMediumBodyGate = "SELECT u.id, u.name || 'x', COUNT(*) AS c, %sCASE WHEN u.age > 18 AND u.flag = 1 THEN 'adult' ELSE 'minor' END " +
	"FROM users u JOIN orders o ON o.uid = u.id AND o.total > 10 " +
	"WHERE u.status IN ('a','b') OR (u.score * 2 + 1) >= 5 GROUP BY u.id, u.name HAVING COUNT(*) > 1 ORDER BY c DESC%s"

// TestReadLocationMatchesInterface guards the unboxed position read: it must
// equal the boxed value, and models.Location must still be exactly
// {Line, Column int} (a new field would be silently dropped).
func TestReadLocationMatchesInterface(t *testing.T) {
	if n := locationType.NumField(); n != 2 {
		t.Fatalf("models.Location has %d fields, want 2 (Line, Column); update readLocation", n)
	}
	for _, f := range []struct {
		idx  int
		name string
	}{{locLine, "Line"}, {locColumn, "Column"}} {
		if sf := locationType.Field(f.idx); sf.Name != f.name || sf.Type.Kind() != reflect.Int {
			t.Fatalf("models.Location field %d is %s %v, want %s int; update locLine/locColumn", f.idx, sf.Name, sf.Type, f.name)
		}
	}
	type holder struct{ Pos models.Location }
	for _, loc := range []models.Location{{}, {Line: 1, Column: 1}, {Line: 7, Column: 42}, {Line: 1 << 20, Column: 3}} {
		v := reflect.ValueOf(holder{Pos: loc}).Field(0)
		boxed, ok := v.Interface().(models.Location)
		if got := readLocation(v); !ok || got != boxed || got != loc {
			t.Fatalf("readLocation = %+v, boxed %+v, want %+v", got, boxed, loc)
		}
	}
}

// TestStructFlagsMatchFieldMaps checks every walk table built while
// transpiling a varied corpus against nameFields and constFields, the source
// of truth, and that the name and constant positions were exercised.
func TestStructFlagsMatchFieldMaps(t *testing.T) {
	corpus := append([]string{
		"UPDATE t SET a = 1, b = c WHERE d = 2",
		"INSERT INTO t (a, b) VALUES (1, 2)",
		"SELECT a FROM t JOIN u USING (id) GROUP BY a ORDER BY a",
		"SELECT a, b FROM t WHERE a IN (SELECT x FROM y) ORDER BY b DESC",
	}, gateSQL...)
	for _, from := range gateDialects() {
		for _, to := range gateDialects() {
			for _, sql := range corpus {
				_, _ = transpile(sql, from, to, true)
			}
		}
	}
	var tables, names, konsts int
	structFlagCache.Range(func(k, v any) bool {
		p, ok := k.(*reflplan.Plan)
		sf, ok2 := v.(*structFlags)
		if !ok || !ok2 {
			t.Fatalf("structFlagCache entry %T -> %T", k, v)
		}
		tables++
		if len(sf.fields) != len(p.Fields) {
			t.Fatalf("%v: %d flags for %d fields", p.Type, len(sf.fields), len(p.Fields))
		}
		wantPos := -1
		if f, ok := p.Type.FieldByName("Pos"); ok && f.Type == locationType && len(f.Index) == 1 {
			wantPos = f.Index[0]
		}
		if sf.pos != wantPos {
			t.Errorf("%v: pos index %d, want %d", p.Type, sf.pos, wantPos)
		}
		for i, fp := range p.Fields {
			key := p.Type.Name() + "." + p.Type.Field(fp.Index).Name
			want := fieldFlags{slotOK: !nameFields[key], konst: constFields[key]}
			if sf.fields[i] != want {
				t.Errorf("%s: flags %+v, want %+v", key, sf.fields[i], want)
			}
			if !want.slotOK {
				names++
			}
			if want.konst {
				konsts++
			}
		}
		return true
	})
	if tables == 0 || names == 0 || konsts == 0 {
		t.Fatalf("corpus built %d tables with %d name and %d constant fields; want each > 0", tables, names, konsts)
	}
}

// TestSeenSet compares seenSet with a map through growth, reuse and the wrap
// of its generation counter. Pointers repeat, also under a second type.
func TestSeenSet(t *testing.T) {
	types := []reflect.Type{reflect.TypeFor[int](), reflect.TypeFor[string]()}
	s := new(seenSet)
	for round, n := range []int{0, 1, 63, 64, 65, 5000, 10, 300, 40} {
		if round == 6 {
			s.gen = math.MaxUint32 - 1 // wraps in the next two rounds
			clear(s.slots)
		}
		want := make(map[seenPtr]bool)
		for i := range 3 * n {
			key := seenPtr{types[i%2], uintptr(8 * (i % n / 2))}
			if got := s.add(key); got == want[key] {
				t.Fatalf("round %d, key %d: add reported new=%v", round, i, got)
			}
			want[key] = true
		}
		if s.n != len(want) {
			t.Fatalf("round %d: %d entries, want %d", round, s.n, len(want))
		}
		s.reset()
	}
}

// TestSeenPool checks putSeen empties a set before pooling it and drops
// oversized sets unchanged, and getSeen never returns a used entry.
func TestSeenPool(t *testing.T) {
	s := getSeen()
	s.add(seenPtr{p: 1})
	putSeen(s)
	if s.n != 0 || !s.add(seenPtr{p: 1}) {
		t.Fatalf("putSeen left entries")
	}
	s.reset()
	big := new(seenSet)
	for i := range maxPooledSeen + 1 {
		big.add(seenPtr{p: uintptr(i + 1)})
	}
	putSeen(big)
	if big.n != maxPooledSeen+1 {
		t.Fatalf("oversized set was cleared (len %d), so it was pooled", big.n)
	}
	putSeen(nil)
	for range 8 {
		if got := getSeen(); got.n != 0 {
			t.Fatalf("getSeen returned %d stale entries", got.n)
		}
	}
}
