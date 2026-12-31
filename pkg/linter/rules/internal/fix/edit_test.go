// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fix_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/performance"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/style"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func explicitAS(t *testing.T) linter.Rule {
	t.Helper()
	r, err := style.NewAliasingConsistencyRule(false).WithParams(map[string]any{"as": "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type fixCase struct {
	name      string
	dialect   keywords.SQLDialect
	sql, want string
}

func checkFixes(t *testing.T, rule linter.Rule, cases []fixCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := linter.New(rule)
			l.SetDialect(tc.dialect)
			before := l.LintString(tc.sql, "")
			if before.SyntaxError() != nil || before.Error != nil {
				t.Fatalf("invalid input: %v %v", before.SyntaxError(), before.Error)
			}
			if tc.sql != tc.want && len(before.Violations) == 0 {
				t.Fatal("missing finding")
			}
			for _, v := range before.Violations {
				if !v.CanAutoFix {
					t.Fatalf("not fixable: %+v", v)
				}
				v.Location.Column += len(tc.sql)
				bound := rule.(linter.DialectAware).WithDialect(tc.dialect)
				if got, err := bound.Fix(tc.sql, []linter.Violation{v}); err != nil || got != tc.sql {
					t.Fatalf("stale location: %q, %v", got, err)
				}
			}
			got, err := l.Fix(tc.sql)
			if err != nil || got != tc.want {
				t.Fatalf("Fix = %q, %v; want %q", got, err, tc.want)
			}
			after := l.LintString(got, "")
			if after.SyntaxError() != nil || after.Error != nil || len(after.Violations) != 0 {
				t.Fatalf("after fix: %v %v %+v", after.SyntaxError(), after.Error, after.Violations)
			}
			if twice, err := l.Fix(got); err != nil || twice != got {
				t.Fatalf("second fix = %q, %v", twice, err)
			}
			if rule.ID() == "L006" || rule.ID() == "L008" {
				sameTokens(t, tc.dialect, tc.sql, got)
			}
		})
	}
}

func sameTokens(t *testing.T, d keywords.SQLDialect, before, after string) {
	t.Helper()
	tk := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tk)
	tk.SetDialect(d)
	tk.KeepExecutableComments(true)
	a, err := tk.TokenizeString(before)
	if err != nil {
		t.Fatal(err)
	}
	b, err := tk.TokenizeString(after)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("token count changed from %d to %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Token.Type != b[i].Token.Type || a[i].Token.Value != b[i].Token.Value {
			t.Fatalf("token %d changed: %v to %v", i, a[i], b[i])
		}
	}
}

func TestColumnAlignmentFix(t *testing.T) {
	checkFixes(t, style.NewColumnAlignmentRule(), []fixCase{
		{"tabs and CRLF", keywords.DialectPostgreSQL,
			"SELECT a,\r\n\tb,\r\n  名前, -- café\r\n    d FROM t",
			"SELECT a,\r\n\tb,\r\n\t名前, -- café\r\n    d FROM t"},
		{"separate lists", keywords.DialectSQLServer,
			"SELECT [a],\n  b,\n c FROM t; SELECT a,\n\tb,\n     c FROM t",
			"SELECT [a],\n  b,\n  c FROM t; SELECT a,\n\tb,\n\tc FROM t"},
		{"literal and comment continuations", keywords.DialectPostgreSQL,
			"SELECT a,\n  'hi\n   bye',\n  $$ab\n z$$, /* start\n    end */ b,\n c FROM t",
			"SELECT a,\n  'hi\n   bye',\n  $$ab\n z$$, /* start\n    end */ b,\n  c FROM t"},
		{"ignored", keywords.DialectMySQL,
			"SELECT a,\n  b,\n c, -- gosqlx:ignore L006\n  d,\n     e FROM t",
			"SELECT a,\n  b,\n c, -- gosqlx:ignore L006\n  d,\n  e FROM t"},
	})
}

func TestCommaPlacementFix(t *testing.T) {
	checkFixes(t, style.NewCommaPlacementRule(style.CommaTrailing), []fixCase{
		{"comments", keywords.DialectPostgreSQL,
			"SELECT 名前 -- one\r\n\t,  'a,\r\n, b' /* two */\r\n\t,\tc FROM t",
			"SELECT 名前, -- one\r\n\t'a,\r\n, b', /* two */\r\n\tc FROM t"},
		{"dollar body and block", keywords.DialectPostgreSQL,
			"SELECT $q$foo,\n, bar$q$ /* x\n, y */\n , b FROM t",
			"SELECT $q$foo,\n, bar$q$, /* x\n, y */\n b FROM t"},
		{"ignored", keywords.DialectClickHouse,
			"SELECT a\n , b -- gosqlx:ignore L008\n , c FROM t",
			"SELECT a\n , b, -- gosqlx:ignore L008\n c FROM t"},
	})
	checkFixes(t, style.NewCommaPlacementRule(style.CommaLeading), []fixCase{
		{"comments", keywords.DialectMySQL,
			"SELECT 名, # keep,\r\n\tb, /* x,\r\n y */\r\n\tc FROM t",
			"SELECT 名 # keep,\r\n\t, b /* x,\r\n y */\r\n\t, c FROM t"},
		{"dollar and string", keywords.DialectPostgreSQL,
			"SELECT $$a,\n,b$$,\n  'x,\ny',\n  order_id FROM t",
			"SELECT $$a,\n,b$$\n  , 'x,\ny'\n  , order_id FROM t"},
		{"ignored", keywords.DialectOracle,
			"SELECT a, -- gosqlx:ignore L008\n  b,\n  c FROM t",
			"SELECT a, -- gosqlx:ignore L008\n  b\n  , c FROM t"},
	})
}

func TestAliasingFix(t *testing.T) {
	checkFixes(t, explicitAS(t), []fixCase{
		{"update and delete", keywords.DialectPostgreSQL,
			"UPDATE t x SET val=1 FROM other o WHERE x.id=o.id; DELETE FROM t x USING other o WHERE x.id=o.id",
			"UPDATE t AS x SET val=1 FROM other AS o WHERE x.id=o.id; DELETE FROM t AS x USING other AS o WHERE x.id=o.id"},
		{"merge", keywords.DialectSQLServer,
			"MERGE INTO t u USING s v ON u.x=v.x WHEN MATCHED THEN UPDATE SET x=v.x;",
			"MERGE INTO t AS u USING s AS v ON u.x=v.x WHEN MATCHED THEN UPDATE SET x=v.x;"},
		{"distinct from", keywords.DialectPostgreSQL,
			"SELECT a IS DISTINCT FROM b diff FROM tt t",
			"SELECT a IS DISTINCT FROM b AS diff FROM tt AS t"},
		{"table function", keywords.DialectPostgreSQL,
			"SELECT x FROM unnest(arr) g(x)",
			"SELECT x FROM unnest(arr) AS g(x)"},
		{"nested", keywords.DialectPostgreSQL,
			"SELECT d.x x, coalesce(d.b, 0)total FROM (SELECT x x, b FROM foo f) d left join sch.bar b ON b.id=d.x",
			"SELECT d.x AS x, coalesce(d.b, 0) AS total FROM (SELECT x AS x, b FROM foo AS f) AS d left join sch.bar AS b ON b.id=d.x"},
		{"comments and quoting", keywords.DialectPostgreSQL,
			"SELECT $$a x, FROM foo f$$ /* alias */ \"名前\", 'a' -- hi\r\n\tlabel FROM t t, u AS x",
			"SELECT $$a x, FROM foo f$$ /* alias */ AS \"名前\", 'a' -- hi\r\n\tAS label FROM t AS t, u AS x"},
		{"oracle", keywords.DialectOracle,
			"SELECT u.id item FROM users u JOIN orders o ON u.id=o.id",
			"SELECT u.id AS item FROM users u JOIN orders o ON u.id=o.id"},
		{"brackets", keywords.DialectSQLServer,
			"SELECT [名] [my name] FROM [table] [tbl]",
			"SELECT [名] AS [my name] FROM [table] AS [tbl]"},
		{"backticks", keywords.DialectMySQL,
			"SELECT t.a `my alias` FROM `table` t",
			"SELECT t.a AS `my alias` FROM `table` AS t"},
		{"ignored", keywords.DialectClickHouse,
			"SELECT a x, -- gosqlx:ignore L009\n b y FROM tab t",
			"SELECT a x, -- gosqlx:ignore L009\n b AS y FROM tab AS t"},
	})
}

func TestOrInsteadOfInFix(t *testing.T) {
	checkFixes(t, performance.NewOrInsteadOfInRule(), []fixCase{
		{"strings", keywords.DialectPostgreSQL,
			"SELECT * FROM t WHERE t.名='O''Neil' OR t.名=$tag$--,\r\n x$tag$ OR t.名=E'abc' -- ok",
			"SELECT * FROM t WHERE t.名 IN ('O''Neil', $tag$--,\r\n x$tag$, E'abc') -- ok"},
		{"precedence", keywords.DialectOracle,
			"SELECT * FROM t WHERE z=1 AND NOT ((a=3) OR (a=2 OR a=1)) AND (b=2 OR b=4 OR b=3)",
			"SELECT * FROM t WHERE z=1 AND NOT (a IN (3, 2, 1)) AND (b IN (2, 4, 3))"},
		{"numeric spelling", keywords.DialectSQLServer,
			"SELECT * FROM t WHERE /* keep */ [T].[a]=-1 OR [T].[a]=2.00 OR [T].[a]=1e5",
			"SELECT * FROM t WHERE /* keep */ [T].[a] IN (-1, 2.00, 1e5)"},
		{"qualified spacing", keywords.DialectPostgreSQL,
			"SELECT * FROM t WHERE t.x = 1 OR t . x=2 OR t. x = 3",
			"SELECT * FROM t WHERE t.x IN (1, 2, 3)"},
		{"grouped operands", keywords.DialectPostgreSQL,
			"SELECT * FROM t WHERE((a)=1) OR a=(2) OR (a=3)",
			"SELECT * FROM t WHERE a IN (1, 2, 3)"},
		{"adjacent strings", keywords.DialectMySQL,
			"SELECT * FROM t WHERE x='a' OR x='b' OR x='c' 'd'",
			"SELECT * FROM t WHERE x IN ('a', 'b', 'c' 'd')"},
		{"pipes", keywords.DialectMySQL,
			"SELECT * FROM t WHERE x=1 || x=2 || x=3",
			"SELECT * FROM t WHERE x IN (1, 2, 3)"},
		{"ignored", keywords.DialectClickHouse,
			"SELECT * FROM t WHERE (a=1 OR a=2 OR a=3) -- gosqlx:ignore L021\r\n\tAND (b=3 OR b=1 OR b=2)",
			"SELECT * FROM t WHERE (a=1 OR a=2 OR a=3) -- gosqlx:ignore L021\r\n\tAND (b IN (3, 1, 2))"},
	})
}

func TestFixCorpus(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "..", "testdata")
	rules := []linter.Rule{style.NewColumnAlignmentRule(), style.NewCommaPlacementRule(style.CommaLeading), style.NewCommaPlacementRule(style.CommaTrailing), explicitAS(t), performance.NewOrInsteadOfInRule()}
	files, parsed := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".sql") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		sql := string(data)
		dialect, _ := keywords.ResolveDialect(filepath.Base(filepath.Dir(path)))
		parser := linter.New()
		parser.SetDialect(dialect)
		valid := parser.LintString(sql, path).SyntaxError() == nil
		if valid {
			parsed++
		}
		for _, r := range rules {
			l := linter.New(r)
			l.SetDialect(dialect)
			got, err := l.Fix(sql)
			if err != nil {
				t.Errorf("%s %s: %v", path, r.ID(), err)
			}
			if got == sql || !valid {
				continue
			}
			if err := parser.LintString(got, path).SyntaxError(); err != nil {
				t.Errorf("%s %s: %v", path, r.ID(), err)
			}
			if r.ID() == "L006" || r.ID() == "L008" {
				sameTokens(t, dialect, sql, got)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed == 0 {
		t.Fatal("empty corpus")
	}
	t.Logf("checked %d files, %d parsed", files, parsed)
}

func TestFixOnlySelectedLocation(t *testing.T) {
	for _, tc := range []struct {
		rule      linter.Rule
		sql, want string
	}{
		{style.NewColumnAlignmentRule(), "SELECT a,\n  b,\n  c,\n d,\n   e FROM t", "SELECT a,\n  b,\n  c,\n d,\n  e FROM t"},
		{style.NewCommaPlacementRule(style.CommaTrailing), "SELECT a\n , b\n , c FROM t", "SELECT a\n , b,\n c FROM t"},
		{explicitAS(t), "SELECT café x FROM tab t", "SELECT café x FROM tab AS t"},
		{performance.NewOrInsteadOfInRule(), "SELECT * FROM t WHERE (a=1 OR a=2 OR a=3) AND (b=1 OR b=2 OR b=3)", "SELECT * FROM t WHERE (a=1 OR a=2 OR a=3) AND (b IN (1, 2, 3))"},
	} {
		t.Run(tc.rule.ID(), func(t *testing.T) {
			res := linter.New(tc.rule).LintString(tc.sql, "")
			if len(res.Violations) != 2 {
				t.Fatalf("findings: %+v", res)
			}
			got, err := tc.rule.Fix(tc.sql, res.Violations[1:])
			if err != nil || got != tc.want {
				t.Fatalf("Fix = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestNoFixWithoutTokens(t *testing.T) {
	for _, r := range []linter.Rule{style.NewColumnAlignmentRule(), style.NewCommaPlacementRule(style.CommaTrailing)} {
		sql := "SELECT a,\n  b,\n  c,\n d\n , 'unterminated"
		l := linter.New(r)
		res := l.LintString(sql, "")
		if res.TokenizeError == nil {
			t.Fatal("expected tokenization error")
		}
		for _, v := range res.Violations {
			if v.CanAutoFix {
				t.Fatal(v)
			}
		}
		if got, err := l.Fix(sql); err != nil || got != sql {
			t.Fatalf("%s: %q, %v", r.ID(), got, err)
		}
	}
}

func TestCommaLocations(t *testing.T) {
	for _, tc := range []struct {
		style     style.CommaStyle
		sql       string
		line, col int
	}{
		{style.CommaLeading, "SELECT 'é', 名,\r\n\tb FROM t", 1, len("SELECT 'é', 名") + 1},
		{style.CommaTrailing, "SELECT a /* x,\n, y */\n\t, 名 FROM t", 3, 2},
	} {
		l := linter.New(style.NewCommaPlacementRule(tc.style))
		vs := l.LintString(tc.sql, "").Violations
		if len(vs) != 1 || vs[0].Location.Line != tc.line || vs[0].Location.Column != tc.col {
			t.Errorf("got %+v for %q", vs, tc.sql)
		}
	}
}

func TestColumnAlignmentNeedsColumnSample(t *testing.T) {
	l := linter.New(style.NewColumnAlignmentRule())
	for _, sql := range []string{
		"SELECT\n\ta,\n  b,\n    c FROM t",
		"SELECT a,\n  b,\n  CASE\n    WHEN x THEN 1\n    WHEN y THEN 2\n    ELSE 0\n  END FROM t",
	} {
		before := l.LintString(sql, "")
		if before.SyntaxError() != nil || len(before.Violations) == 0 {
			t.Fatalf("expected alignment findings: %+v", before)
		}
		for _, v := range before.Violations {
			if v.CanAutoFix {
				t.Errorf("ambiguous alignment: %+v", v)
			}
		}
		if got, err := l.Fix(sql); err != nil || got != sql {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}
