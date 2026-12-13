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

package keywords_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/keywords"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Walk every SQL file, including nested corpus directories. Fail on missing
// fixtures so a working-directory mistake cannot silently weaken coverage.
func walkSQL(tb testing.TB, visit func(path, dialect, sql string)) {
	tb.Helper()
	for _, root := range []string{"../../../../testdata/realworld", "../../../../testdata/corpus"} {
		count := 0
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || filepath.Ext(path) != ".sql" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			dialect := ""
			if strings.HasSuffix(root, "realworld") {
				dialect = strings.Split(rel, string(filepath.Separator))[0]
			}
			visit(path, dialect, string(data))
			count++
			return nil
		})
		if err != nil {
			tb.Fatal(err)
		}
		if count == 0 {
			tb.Fatalf("no SQL fixtures in %s", root)
		}
	}
}

func dialectRule(style keywords.CaseStyle, dialect string) *keywords.KeywordCaseRule {
	return keywords.NewKeywordCaseRule(style).WithDialect(sqlkeywords.SQLDialect(dialect)).(*keywords.KeywordCaseRule)
}

func TestKeywordCaseTokenAware(t *testing.T) {
	tests := []struct {
		name      string
		dialect   string
		style     keywords.CaseStyle
		sql       string
		wantWords []string
		wantFixed string
	}{
		{
			name: "mariadb backtick identifiers are untouched", dialect: "mariadb", style: keywords.CaseUpper,
			sql:       "SELECT `id`, `group` FROM `order` WHERE `select` = 1",
			wantWords: []string{}, wantFixed: "SELECT `id`, `group` FROM `order` WHERE `select` = 1",
		},
		{
			name: "mariadb lowercase keywords around backticks", dialect: "mariadb", style: keywords.CaseUpper,
			sql:       "select `id`, `group` from `order` where `select` = 1",
			wantWords: []string{"select", "from", "where"}, wantFixed: "SELECT `id`, `group` FROM `order` WHERE `select` = 1",
		},
		{
			name: "clickhouse columns and functions are case-sensitive", dialect: "clickhouse", style: keywords.CaseUpper,
			sql:       "select range(1, 2), nullIf(a, b), table, partition, rows from system.parts where `table` = 'x' and rows > 5 order by partition",
			wantWords: []string{"select", "from", "where", "and", "order", "by"},
			wantFixed: "SELECT range(1, 2), nullIf(a, b), table, partition, rows FROM system.parts WHERE `table` = 'x' AND rows > 5 ORDER BY partition",
		},
		{
			name: "clickhouse non-reserved words used as columns", dialect: "clickhouse", style: keywords.CaseUpper,
			sql:       "select offset, values, set, end, left from t order by offset",
			wantWords: []string{"select", "from", "order", "by"},
			wantFixed: "SELECT offset, values, set, end, left FROM t ORDER BY offset",
		},
		{
			name: "clickhouse engine and index type names", dialect: "clickhouse", style: keywords.CaseUpper,
			sql:       "create table t (a UInt8, index i a type set(100) granularity 1) engine = Join(ANY, LEFT, a); create table u (k UInt8) engine = Set",
			wantWords: []string{"create", "table", "index", "create", "table"},
			wantFixed: "CREATE TABLE t (a UInt8, INDEX i a type set(100) granularity 1) engine = Join(ANY, LEFT, a); CREATE TABLE u (k UInt8) engine = Set",
		},
		{
			name: "clickhouse case-when and joins stay keywords", dialect: "clickhouse", style: keywords.CaseUpper,
			sql:       "select case when x then y else z end from t left join u on t.a = u.a union all select 1",
			wantWords: []string{"select", "case", "when", "then", "else", "end", "from", "left", "join", "on", "union", "all", "select"},
			wantFixed: "SELECT CASE WHEN x THEN y ELSE z END FROM t LEFT JOIN u ON t.a = u.a UNION ALL SELECT 1",
		},
		{
			name: "column alias spelled table", dialect: "postgresql", style: keywords.CaseUpper,
			sql:       "select cast(a as int) as table, b from t",
			wantWords: []string{"select", "cast", "as", "as", "from"},
			wantFixed: "SELECT CAST(a AS int) AS table, b FROM t",
		},
		{
			name: "sqlite binds, comments and delimited names", dialect: "sqlite", style: keywords.CaseUpper,
			sql:       "select 1 -- select from where\nfrom t where a = :offset and [where] = 1 and `order` = 2 /* limit */ limit @rows",
			wantWords: []string{"select", "from", "where", "and", "and", "limit"},
			wantFixed: "SELECT 1 -- select from where\nFROM t WHERE a = :offset AND [where] = 1 AND `order` = 2 /* limit */ LIMIT @rows",
		},
		{
			name: "bigquery backticked project path", dialect: "bigquery", style: keywords.CaseUpper,
			sql:       "select * from `p.d.table` where `select` = 1",
			wantWords: []string{"select", "from", "where"},
			wantFixed: "SELECT * FROM `p.d.table` WHERE `select` = 1",
		},
		{
			name: "oracle comments", dialect: "oracle", style: keywords.CaseUpper,
			sql:       "SELECT 1 FROM dual -- where from select\n/* group by */ WHERE 1 = 1",
			wantWords: []string{}, wantFixed: "SELECT 1 FROM dual -- where from select\n/* group by */ WHERE 1 = 1",
		},
		{
			name: "lower style", dialect: "postgresql", style: keywords.CaseLower,
			sql:       "SELECT a FROM t WHERE b IS NULL -- SELECT",
			wantWords: []string{"SELECT", "FROM", "WHERE", "IS", "NULL"}, wantFixed: "select a from t where b is null -- SELECT",
		},
		{
			name: "qualified names and aliases are identifiers", dialect: "postgresql", style: keywords.CaseUpper,
			sql:       "SELECT t.rows, t.key AS partition, u.table FROM t JOIN u ON t.id = u.id",
			wantWords: []string{}, wantFixed: "SELECT t.rows, t.key AS partition, u.table FROM t JOIN u ON t.id = u.id",
		},
		{
			name: "grammar uses of ambiguous words stay keywords", dialect: "postgresql", style: keywords.CaseUpper,
			sql:       "create table t (id int primary key); select sum(a) over (partition by b order by c rows between unbounded preceding and current row) from t",
			wantWords: []string{"create", "table", "primary", "key", "select", "over", "partition", "by", "order", "by", "rows", "between", "unbounded", "preceding", "and", "current", "row", "from"},
			wantFixed: "CREATE TABLE t (id int PRIMARY KEY); SELECT sum(a) OVER (PARTITION BY b ORDER BY c ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM t",
		},
		{
			name: "dollar-quoted body", dialect: "postgresql", style: keywords.CaseUpper,
			sql:       "do $$ begin select 1 from t where x = 1; end $$",
			wantWords: []string{}, // the body is one string token
			wantFixed: "do $$ begin select 1 from t where x = 1; end $$",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := dialectRule(tt.style, tt.dialect)
			l := linter.New(rule)
			l.SetDialect(sqlkeywords.SQLDialect(tt.dialect))
			res := l.LintString(tt.sql, "t.sql")
			got := []string{}
			for _, v := range res.Violations {
				got = append(got, strings.Split(v.Message, "'")[1])
			}
			if strings.Join(got, ",") != strings.Join(tt.wantWords, ",") {
				t.Fatalf("violations = %v, want %v", got, tt.wantWords)
			}
			fixed, err := l.Rules()[0].Fix(tt.sql, res.Violations)
			if err != nil {
				t.Fatal(err)
			}
			if fixed != tt.wantFixed {
				t.Fatalf("Fix =\n%q\nwant\n%q", fixed, tt.wantFixed)
			}
			again, _ := l.Rules()[0].Fix(fixed, nil)
			if again != fixed {
				t.Fatalf("Fix is not idempotent: %q then %q", fixed, again)
			}
			// Checking a context built without tokens gives the same findings.
			own, err := rule.Check(linter.NewContext(tt.sql, "t.sql"))
			if err != nil {
				t.Fatal(err)
			}
			if len(own) != len(res.Violations) {
				t.Fatalf("self-tokenized Check found %d violations, linter found %d", len(own), len(res.Violations))
			}
		})
	}
}

func TestKeywordCaseViolationLocations(t *testing.T) {
	sql := "select `a`,\n  b from\n\tt"
	l := linter.New(keywords.NewKeywordCaseRule(keywords.CaseUpper))
	res := l.LintString(sql, "t.sql")
	var got [][2]int
	for _, v := range res.Violations {
		got = append(got, [2]int{v.Location.Line, v.Location.Column})
	}
	want := [][2]int{{1, 1}, {2, 5}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("locations = %v, want %v", got, want)
	}
}

func TestKeywordCaseUntokenizableIsLeftAlone(t *testing.T) {
	rule := keywords.NewKeywordCaseRule(keywords.CaseUpper)
	sql := "select 'unterminated from"
	got, err := rule.Fix(sql, nil)
	if err != nil || got != sql {
		t.Fatalf("Fix = %q, %v; want input unchanged", got, err)
	}
}

// TestKeywordCaseFixPreservesAST fixes every statement of the corpora and
// checks that fixing is idempotent and that the fixed SQL parses to the same
// tree apart from keyword case.
func TestKeywordCaseFixPreservesAST(t *testing.T) {
	checked, changed := 0, 0
	check := func(t *testing.T, dialect, sql string) {
		t.Helper()
		for _, style := range []keywords.CaseStyle{keywords.CaseUpper, keywords.CaseLower} {
			rule := dialectRule(style, dialect)
			fixed, err := rule.Fix(sql, nil)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := rule.Fix(fixed, nil)
			if again != fixed {
				t.Fatalf("%s: Fix not idempotent for %q", style, sql)
			}
			if fixed == sql {
				continue
			}
			before, errB := gosqlx.ParseWithDialect(sql, sqlkeywords.SQLDialect(dialect))
			if errB != nil {
				continue // only SQL the parser accepts has an AST to compare
			}
			after, errA := gosqlx.ParseWithDialect(fixed, sqlkeywords.SQLDialect(dialect))
			if errA != nil {
				t.Fatalf("%s: fixed SQL no longer parses (%v)\noriginal: %q\nfixed:    %q", style, errA, sql, fixed)
			}
			if b, a := strings.ToLower(before.SQL()), strings.ToLower(after.SQL()); b != a {
				t.Fatalf("%s: fix changed the tree\noriginal: %q\nfixed:    %q\nbefore: %s\nafter:  %s", style, sql, fixed, b, a)
			}
			changed++
		}
		checked++
	}
	walkSQL(t, func(path, dialect, sql string) {
		for _, stmt := range gosqlx.SplitStatements(sql, dialect) {
			check(t, dialect, stmt)
		}
	})
	t.Logf("checked %d statements, %d fixes compared", checked, changed)
}
