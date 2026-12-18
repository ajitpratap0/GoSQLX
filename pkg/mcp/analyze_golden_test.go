// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	mcpmcp "github.com/mark3labs/mcp-go/mcp"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var updateAnalyzeGolden = flag.Bool("update-analyze-golden", false,
	"rewrite testdata/analyze_golden.json from the current analyze_sql output")

const analyzeGoldenFile = "testdata/analyze_golden.json"

// analyzeGoldenSQL is a hand-picked set that covers valid, invalid, empty,
// comment-only, procedural (unchecked) and multi-statement input.
var analyzeGoldenSQL = []string{
	"",
	" \n\t ",
	";",
	" ; ;\n-- x",
	"-- only a comment",
	"/* block */",
	"SELECT 1",
	"SELECT id, name FROM users WHERE id = 1",
	"SELECT * FROM users",
	"select u.id, count(o.id) as n from users u left join orders o on o.user_id = u.id where u.status in ('a','b') group by u.id having count(o.id) > 2 order by n desc limit 50",
	"SELECT a FROM t1 UNION ALL SELECT a FROM t2 EXCEPT SELECT a FROM t3",
	"WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r",
	"SELECT id, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC) AS rn FROM emp",
	"SELECT 1; SELECT 2; SELECT 3",
	"INSERT INTO t (a, b) VALUES (1, 'x'), (2, 'y')",
	"UPDATE t SET a = a + 1 WHERE id IN (SELECT id FROM s)",
	"DELETE FROM t WHERE a = 1 OR 1=1",
	"CREATE TABLE t (id INT PRIMARY KEY, name VARCHAR(50) NOT NULL)",
	"SELECT * FROM users WHERE name = '' OR '1'='1' --",
	"SELECT * FROM t WHERE id = 1; DROP TABLE users; --",
	"SELECT a, b FROM t WHERE c LIKE '%x%' AND d BETWEEN 1 AND 10",
	"SELECT",
	"SELEC 1",
	"SELECT * FROM",
	"SELECT 'unterminated",
	"SELECT * FROM t WHERE (a = 1",
	"SELECT é世界 FROM \"t\" WHERE x = ' '",
	"SELECT 1 GO SELECT 2",
	"BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH",
	"CREATE PROCEDURE p AS BEGIN SELECT 1; END",
	"DECLARE @x INT = 1; SELECT @x",
	"DO $$ BEGIN PERFORM 1; END $$",
	"CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END $$",
	"SELECT * FROM t LIMIT 5 OFFSET 2",
	"SELECT TOP 5 * FROM t",
	"SELECT * FROM dual",
	"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id)",
}

// analyzeGoldenDialects covers the default pipeline, aliases and every dialect.
func analyzeGoldenDialects() []string {
	out := []string{"", "MSSQL", "pg", "bogus-dialect"}
	for _, d := range sqlkeywords.AllDialects() {
		out = append(out, string(d))
	}
	return out
}

type analyzeGoldenCase struct{ key, sql, dialect string }

// analyzeGoldenCases builds the case list: the hand-picked set across every
// dialect, truncated (usually invalid) variants of the portable queries, and a
// deterministic sample of the benchmark corpus in its own dialect and in the
// default pipeline.
func analyzeGoldenCases(t testing.TB) []analyzeGoldenCase {
	t.Helper()
	var cases []analyzeGoldenCase
	add := func(name, sql, dialect string) {
		cases = append(cases, analyzeGoldenCase{key: fmt.Sprintf("%s|%s", name, dialect), sql: sql, dialect: dialect})
	}
	for i, sql := range analyzeGoldenSQL {
		for _, d := range analyzeGoldenDialects() {
			add(fmt.Sprintf("hand#%02d", i), sql, d)
		}
	}
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load benchmark corpus: %v", err)
	}
	for _, q := range set.Portable() {
		add("portable/"+q.ID, q.SQL, "")
		add("portable/"+q.ID+"/trunc", q.SQL[:len(q.SQL)/2], "")
		add("portable/"+q.ID+"/pg", q.SQL, "postgresql")
	}
	n := 0
	for _, st := range set.All() {
		n++
		if n%6 != 0 || len(st.SQL) > 6000 {
			continue
		}
		add("corpus/"+st.Key(), st.SQL, st.Dialect)
		add("corpus/"+st.Key(), st.SQL, "")
		if n%12 == 0 {
			add("corpus/"+st.Key()+"/trunc", st.SQL[:len(st.SQL)*2/3], st.Dialect)
		}
	}
	return cases
}

func analyzeText(t testing.TB, sql, dialect string) string {
	t.Helper()
	res, err := handleAnalyzeSQL(context.Background(), makeReq(map[string]any{"sql": sql, "dialect": dialect}))
	if err != nil || res == nil {
		t.Fatalf("analyze(%q, %q): result %v, err %v", sql, dialect, res, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("analyze(%q, %q): no content", sql, dialect)
	}
	text, ok := res.Content[0].(mcpmcp.TextContent)
	if !ok {
		t.Fatalf("analyze(%q, %q): content is %T", sql, dialect, res.Content[0])
	}
	if res.IsError {
		return "ERROR:" + text.Text
	}
	return text.Text
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestAnalyzeSQLGolden pins the analyze_sql response bytes, including the
// "errors" map keys and error strings. The hashes were generated from the
// fan-out implementation that parsed the input once per sub-tool; the
// parse-once implementation must reproduce every byte.
func TestAnalyzeSQLGolden(t *testing.T) {
	cases := analyzeGoldenCases(t)
	got := make(map[string]string, len(cases))
	texts := make(map[string]string, len(cases)) // kept to show the output of a mismatch
	for _, c := range cases {
		text := analyzeText(t, c.sql, c.dialect)
		got[c.key], texts[c.key] = sha(text), text
	}
	if *updateAnalyzeGolden {
		b, err := json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.FromSlash(analyzeGoldenFile), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d cases", len(got))
		return
	}
	raw, err := os.ReadFile(filepath.FromSlash(analyzeGoldenFile))
	if err != nil {
		t.Fatalf("read golden (run with -update-analyze-golden): %v", err)
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Errorf("golden has %d cases, corpus yields %d", len(want), len(got))
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	bad := 0
	for _, k := range keys {
		if want[k] != got[k] {
			bad++
			if bad <= 10 {
				t.Errorf("analyze_sql output changed for %s (golden sha %s, got %s):\n%s", k, want[k], got[k], texts[k])
			}
		}
	}
	if bad > 10 {
		t.Errorf("... and %d more", bad-10)
	}
}

// legacyValidateSQLInternal is validateSQLInternal as it was before the
// parse-once change: gosqlx.Validate, then gosqlx.Parse.
func legacyValidateSQLInternal(sql, dialect string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}
	var (
		tree  *ast.AST
		empty bool
	)
	if resolved != "" {
		tree, empty, err = parseOrEmpty(sql, resolved)
	} else {
		if err = gosqlx.Validate(sql); err == nil {
			tree, err = gosqlx.Parse(sql)
		}
		if err != nil && !hasStatementTokens(sql, "") {
			tree, empty, err = nil, true, nil
		}
	}
	out := map[string]any{}
	if resolved != "" {
		out["dialect"] = string(resolved)
	}
	if empty {
		out["valid"] = true
		out["statement_count"] = 0
		out["unchecked_statements"] = map[string]any{"count": 0, "statements": []map[string]any{}}
		return out, nil
	}
	if err != nil {
		out["valid"] = false
		out["error"] = err.Error()
		return out, nil
	}
	defer ast.ReleaseAST(tree)
	out["valid"] = true
	out["statement_count"] = countStatements(tree)
	out["unchecked_statements"] = uncheckedResult(tree)
	return out, nil
}

// TestValidateSQLInternalMatchesLegacy compares the parse-once validate with
// the Validate-then-Parse original over valid, invalid and empty input, in
// every dialect.
func TestValidateSQLInternalMatchesLegacy(t *testing.T) {
	for _, c := range analyzeGoldenCases(t) {
		want, wantErr := legacyValidateSQLInternal(c.sql, c.dialect)
		got, gotErr := validateSQLInternal(c.sql, c.dialect)
		if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
			t.Fatalf("%s: error = %v, want %v", c.key, gotErr, wantErr)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: validate = %v, want %v", c.key, got, want)
		}
	}
}

// TestValidateSQLInternalOracleExecuteLines covers SQL*Plus execute lines: "/"
// alone is a terminator but "/ -- c" is division, and the token-only and
// source-aware entry points must not change the verdict.
func TestValidateSQLInternalOracleExecuteLines(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1\n/ -- c\n2 FROM dual",
		"SELECT 1\n/ /* c */\n2 FROM dual",
		"SELECT 10\n/ -- c\n2 FROM dual;",
		"BEGIN NULL; END;\n/ -- run\nSELECT 1 FROM dual",
		"BEGIN NULL; END;\n/\nSELECT 1 FROM dual",
		"SELECT 1 FROM dual\n/",
	} {
		for _, d := range []string{"", "oracle", "postgresql"} {
			want, wantErr := legacyValidateSQLInternal(sql, d)
			got, gotErr := validateSQLInternal(sql, d)
			if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
				t.Fatalf("%q/%s: error = %v, want %v", sql, d, gotErr, wantErr)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q/%s: validate = %v, want %v", sql, d, got, want)
			}
		}
	}
}

// TestAnalyzeSQLMatchesStandaloneTools checks that the sub-results inside the
// combined analyze_sql response equal what the standalone tool functions
// return, so deriving them from one shared parse changes nothing.
func TestAnalyzeSQLMatchesStandaloneTools(t *testing.T) {
	for _, c := range analyzeGoldenCases(t) {
		if _, err := resolveDialect(c.dialect); err != nil {
			continue
		}
		var combined map[string]any
		if err := json.Unmarshal([]byte(analyzeText(t, c.sql, c.dialect)), &combined); err != nil {
			t.Fatalf("%s: %v", c.key, err)
		}
		errs, _ := combined["errors"].(map[string]any)
		type tool struct {
			name string
			fn   func() (map[string]any, error)
		}
		tools := []tool{
			{"validate", func() (map[string]any, error) { return legacyValidateSQLInternal(c.sql, c.dialect) }},
			{"parse", func() (map[string]any, error) { return parseSQLInternal(c.sql, c.dialect) }},
			{"metadata", func() (map[string]any, error) { return extractMetadataInternal(c.sql, c.dialect) }},
			{"security", func() (map[string]any, error) { return securityScanInternal(c.sql) }},
			{"lint", func() (map[string]any, error) { return lintSQLInternal(c.sql, c.dialect) }},
			{"format", func() (map[string]any, error) { return formatSQLForDialect(c.sql, 2, false, false, c.dialect) }},
		}
		for _, tl := range tools {
			want, werr := tl.fn()
			if werr != nil {
				if got, _ := errs[tl.name].(string); got != werr.Error() {
					t.Fatalf("%s: errors[%s] = %q, want %q", c.key, tl.name, got, werr.Error())
				}
				if _, present := combined[tl.name]; present {
					t.Fatalf("%s: %s present despite error", c.key, tl.name)
				}
				continue
			}
			wb, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			var wantNorm any
			if err := json.Unmarshal(wb, &wantNorm); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(combined[tl.name], wantNorm) {
				t.Fatalf("%s: %s = %v, want %v", c.key, tl.name, combined[tl.name], wantNorm)
			}
		}
		if len(errs) > 0 && !strings.Contains(fmt.Sprint(combined), "errors") {
			t.Fatalf("%s: errors map lost", c.key)
		}
	}
}
