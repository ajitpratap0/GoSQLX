// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// tautologySeverities returns the severity of the tautology finding of both
// scan paths, "" for none. parsed is false when sql does not parse.
func tautologySeverities(sql string, d keywords.SQLDialect) (text, tree Severity, parsed bool) {
	sev := func(fs []Finding) Severity {
		for _, want := range []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow} {
			for _, f := range fs {
				if f.Pattern == PatternTautology && f.Severity == want {
					return want
				}
			}
		}
		return ""
	}
	s := NewScanner()
	text = sev(s.ScanSQL(sql).Findings)
	parsedTree, err := gosqlx.ParseWithDialect(sql, d)
	if err != nil {
		return text, "", false
	}
	defer ast.ReleaseAST(parsedTree)
	return text, sev(s.Scan(parsedTree).Findings), true
}

// An always-true term AND-ed after another one, or leading an AND group after
// an OR, is MEDIUM. Negated and grouped constants fold like plain ones.
func TestAndTautology(t *testing.T) {
	const (
		none = Severity("")
		med  = SeverityMedium
		crit = SeverityCritical
	)
	for _, tc := range []struct {
		cond     string
		sel, del Severity
	}{
		// AND-connected.
		{"id = 1 AND 1 = 1", med, med},
		{"id = 1 AND 'a'='a'", med, med},
		{"id = 1 AND 2 > 1", med, med},
		{"id = 1 AND TRUE", med, med},
		{"id = 1 AND (1=1)", med, med},
		{"id = 1 AND ((1=1) AND 2=2)", med, med},
		{"id = 1 AND a = a", med, med},
		{"id = 1 AND 1=1 AND x = 2", med, med},
		{"id = 1 AND NOT 1=2", med, med},
		{"id IN (SELECT id FROM u WHERE x = 1 AND 1=1)", med, med},
		{"(id IN (1, 2) AND 1=1)", med, med},
		{"id BETWEEN 1 AND 5 AND 1=1", med, med},
		// The AND group after an OR: a login bypass, not a whole tautology.
		{"x = '' OR 'a'='a' AND y = ''", med, med},
		{"x = '' OR y = '' AND 'a'='a'", med, med},
		// CRITICAL wins over an earlier MEDIUM.
		{"id = 1 AND 1=1 OR 2=2", crit, crit},
		{"id = 1 AND 1=1 AND (x = 2 OR 3=3)", crit, crit},
		// Negation and grouping.
		{"id = 1 OR NOT FALSE", crit, crit},
		{"id = 1 OR NOT 1=2", crit, crit},
		{"id = 1 OR NOT (1=2)", crit, crit},
		{"id = 1 OR NOT (1=1 AND 1=2)", crit, crit},
		{"id = 1 OR NOT NOT 1=1", crit, crit},
		{"id = 1 OR " + strings.Repeat("NOT ", 20) + "1=1", crit, crit},
		{"id = 1 OR " + strings.Repeat("NOT ", 21) + "1=2", crit, crit},
		{"id = 1 OR " + strings.Repeat("(", 20) + "1=1 AND 2=2" + strings.Repeat(")", 20), crit, crit},
		{"id = 1 OR (1=1 AND 2=2)", crit, crit},
		{"id = 1 OR 1=1 AND 2=2", crit, crit},
		{"id = 1 OR (1)", crit, crit},
		{"id = 1 OR " + strings.Repeat("(", 20) + "1=1" + strings.Repeat(")", 20), crit, crit},
		{"id = 1 AND " + strings.Repeat("(", 20) + "1=1" + strings.Repeat(")", 20), med, med},
		{"1=1 AND 2=2", med, crit},
		{"NOT 1=2", med, crit},
		// The query-builder idiom: the constant leads.
		{"1=1 AND id = 1", none, none},
		{"(1=1 AND id = 1)", none, none},
		{"1=1 AND 2=2 AND id = 1", none, none},
		{"1=1 AND x = 2 AND 1=1", med, med},
		{"id = 1 OR (1=1 AND x = 2)", none, none},
		{"id = 1 AND (1=1 AND x = 2)", none, none},
		// Not always true.
		{"id = 1 AND 1=2", none, none},
		{"id = 1 AND FALSE", none, none},
		{"id = 1 AND NOT 1=1", none, none},
		{"id = 1 OR NOT 1=1", none, none},
		{"id = 1 OR NOT TRUE", none, none},
		{"id = 1 OR NOT NULL IS NULL", none, none},
		{"id = 1 AND a = b", none, none},
		{"a.id = b.id AND x = 'x'", none, none},
		{"id = 1 AND x IS NOT NULL", none, none},
		// The AND of BETWEEN is not a connector.
		{"id BETWEEN 1 AND 5", none, none},
		{"id NOT BETWEEN 1 AND 5 AND x = 2", none, none},
		{"id BETWEEN (1) AND (5)", none, none},
		{"id BETWEEN CASE WHEN x = 2 THEN 1 ELSE 2 END AND 5", none, none},
		{"id BETWEEN CASE WHEN x = 2 AND y = 3 THEN 1 ELSE 2 END AND 5", none, none},
	} {
		for prefix, want := range map[string]Severity{"SELECT * FROM t WHERE ": tc.sel, "DELETE FROM t WHERE ": tc.del} {
			sql := prefix + tc.cond
			text, tree, parsed := tautologySeverities(sql, keywords.DialectGeneric)
			if !parsed {
				t.Errorf("%q does not parse", sql)
			}
			if text != want || tree != want {
				t.Errorf("%q: ScanSQL %q, Scan %q, want %q", sql, text, tree, want)
			}
		}
	}
}

// Forms outside a plain WHERE.
func TestAndTautologyContexts(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		want    Severity
		dialect keywords.SQLDialect
	}{
		{"SELECT * FROM a JOIN b ON a.id = b.id AND 1=1", SeverityMedium, keywords.DialectGeneric},
		{"SELECT * FROM a JOIN b ON 1=1 AND a.id = b.id", "", keywords.DialectGeneric},
		{"SELECT x FROM t GROUP BY x HAVING COUNT(*) > 1 AND 1=1", SeverityMedium, keywords.DialectGeneric},
		{"SELECT CASE WHEN x = 1 AND 1=1 THEN 2 END FROM t", SeverityMedium, keywords.DialectGeneric},
		{"SELECT * FROM t WHERE id = 1 && 1=1", SeverityMedium, keywords.DialectMySQL},
		{"SELECT * FROM t WHERE id = 1 OR !0", SeverityCritical, keywords.DialectMySQL},
		{"SELECT * FROM t WHERE id = 1 OR !(1=2)", SeverityCritical, keywords.DialectMySQL},
		{"SELECT * FROM t WHERE id = 1 OR !1", "", keywords.DialectMySQL},
		// A select list computes a value; it filters nothing.
		{"SELECT 5 BETWEEN 1 AND 10 AND 6 NOT IN (1, 2) FROM t", "", keywords.DialectSQLite},
		{"SELECT x AND 1=1 FROM t", "", keywords.DialectSQLite},
		// A window frame's AND belongs to its BETWEEN.
		{"SELECT SUM(x) OVER (ORDER BY y ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) FROM t WHERE z = 1", "", keywords.DialectPostgreSQL},
		{"UPDATE t SET a = b WHERE id = 1 AND 1=1", SeverityMedium, keywords.DialectGeneric},
	} {
		text, tree, parsed := tautologySeverities(tc.sql, tc.dialect)
		if !parsed {
			t.Errorf("%q does not parse", tc.sql)
		}
		if text != tc.want || tree != tc.want {
			t.Errorf("%q: ScanSQL %q, Scan %q, want %q", tc.sql, text, tree, tc.want)
		}
	}
	// Injected fragments that are not statements.
	for _, sql := range []string{"1 AND 1=1", "' AND '1'='1", "1' AND 'a'='a' --", "1) AND (1=1", "1) AND ((1=1"} {
		if text, _, _ := tautologySeverities(sql, keywords.DialectGeneric); text != SeverityMedium {
			t.Errorf("ScanSQL(%q): severity %q, want MEDIUM", sql, text)
		}
	}
}

// ScanSQL and Scan classify random conditions alike.
func TestTautologyPathsAgree(t *testing.T) {
	atoms := []string{"1=1", "1=2", "2>1", "TRUE", "FALSE", "a=1", "b=b", "'x'='x'", "1 IN (2)", "3 BETWEEN 1 AND 4", "c BETWEEN 1 AND 4", "NULL IS NULL", "d IS NOT NULL"}
	rng := rand.New(rand.NewPCG(11, 13))
	var gen func(b *strings.Builder, depth int)
	gen = func(b *strings.Builder, depth int) {
		switch n := rng.IntN(10); {
		case depth == 0 || n < 2:
			b.WriteString(atoms[rng.IntN(len(atoms))])
		case n < 6:
			gen(b, depth-1)
			b.WriteString([]string{" AND ", " OR "}[rng.IntN(2)])
			gen(b, depth-1)
		case n < 8:
			b.WriteString("(")
			gen(b, depth-1)
			b.WriteString(")")
		default:
			b.WriteString("NOT ")
			gen(b, 0)
		}
	}
	cases := 20000
	if testing.Short() || raceEnabled {
		cases = 3000
	}
	for range cases {
		var b strings.Builder
		b.WriteString([]string{"SELECT * FROM t WHERE ", "DELETE FROM t WHERE "}[rng.IntN(2)])
		gen(&b, 4)
		sql := b.String()
		text, tree, parsed := tautologySeverities(sql, keywords.DialectGeneric)
		if !parsed {
			t.Fatalf("%q does not parse", sql)
		}
		if text != tree {
			t.Fatalf("%q: ScanSQL %q, Scan %q", sql, text, tree)
		}
	}
}

// Hostile nesting and long chains stay linear.
func TestTautologyScanIsLinear(t *testing.T) {
	if raceEnabled {
		t.Skip("timing under the race detector")
	}
	const n = 200_000
	s := NewScanner()
	for name, sql := range map[string]string{
		"parens":       "SELECT * FROM t WHERE " + strings.Repeat("(", n) + "1=1",
		"and parens":   "SELECT * FROM t WHERE a = 1 AND " + strings.Repeat("(", n) + "1=1",
		"not":          "SELECT * FROM t WHERE " + strings.Repeat("NOT ", n) + "1=1",
		"open and":     "SELECT * FROM t WHERE " + strings.Repeat("(1=1 AND ", n) + "x",
		"false and":    "SELECT * FROM t WHERE x = 1" + strings.Repeat(" AND 1=2", n),
		"leading and":  "SELECT * FROM t WHERE 1=1" + strings.Repeat(" AND 1=1", n) + " AND x = 1",
		"closed and":   "SELECT * FROM t WHERE " + strings.Repeat("x) AND y = 1 ", n),
		"open between": "SELECT * FROM t WHERE x = 1" + strings.Repeat(" OR (x BETWEEN 1 AND 2", n),
	} {
		start := time.Now()
		s.ScanSQL(sql)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v for %d repeats", name, d, n)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}
