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

package cmd

import (
	"strings"
	"testing"
)

// TestCLI_DialectNamesEverywhere pins that every command resolves dialect
// names the same way: any casing, every alias.
func TestCLI_DialectNamesEverywhere(t *testing.T) {
	names := []string{"PostgreSQL", "POSTGRES", "pg", "Pg", "mssql", "MSSQL", "tsql", "sql-server",
		"SqlServer", "sqlite3", "SQLite", "generic", "BigQuery", "REDSHIFT", "MySQL", "mariadb", "oracle",
		"snowflake", "ClickHouse"}
	for _, name := range names {
		for _, cmd := range []string{"validate", "parse", "format", "lint", "analyze"} {
			t.Run(cmd+"/"+name, func(t *testing.T) {
				res := runCLI(t, nil, cmd, "--dialect", name, "SELECT 1")
				if res.err != nil && strings.Contains(res.err.Error(), "unknown SQL dialect") {
					t.Fatalf("%s --dialect %s rejected: %v", cmd, name, res.err)
				}
			})
		}
		t.Run("transpile/"+name, func(t *testing.T) {
			for _, flag := range []string{"--from", "--to"} {
				res := runCLI(t, nil, "transpile", flag, name, "SELECT 1")
				if res.err != nil && strings.Contains(res.err.Error(), "unknown SQL dialect") {
					t.Fatalf("transpile %s %s rejected: %v", flag, name, res.err)
				}
			}
		})
	}
}

func TestCLI_ValidateDialectCaseAndAlias(t *testing.T) {
	res := runCLI(t, nil, "validate", "--dialect", "PostgreSQL", "select 1")
	if res.err != nil {
		t.Fatalf("validate --dialect PostgreSQL: %v", res.err)
	}
	res = runCLI(t, nil, "validate", "--dialect", "mssql", "BEGIN TRY SELECT 1; END TRY BEGIN CATCH SELECT 2; END CATCH")
	if res.err != nil {
		t.Fatalf("validate --dialect mssql: %v", res.err)
	}
	res = runCLI(t, nil, "validate", "--dialect", "bogus", "select 1")
	if res.err == nil || !strings.Contains(res.err.Error(), "aliases:") {
		t.Fatalf("unknown dialect error = %v, want it to list aliases", res.err)
	}
}

func TestCLI_TranspileAllDialects(t *testing.T) {
	for _, tt := range []struct{ from, to string }{
		{"generic", "postgres"}, {"bigquery", "postgres"}, {"redshift", "mysql"},
		{"postgres", "bigquery"}, {"MySQL", "Redshift"}, {"mssql", "GENERIC"},
	} {
		res := runCLI(t, nil, "transpile", "--from", tt.from, "--to", tt.to, "SELECT 1")
		if res.err != nil {
			t.Errorf("transpile %s -> %s: %v", tt.from, tt.to, res.err)
			continue
		}
		if !strings.Contains(res.stdout, "SELECT 1") {
			t.Errorf("transpile %s -> %s output = %q", tt.from, tt.to, res.stdout)
		}
	}
	if res := runCLI(t, nil, "transpile", "--from", "nosuch", "SELECT 1"); res.err == nil ||
		!strings.Contains(res.err.Error(), "generic") || !strings.Contains(res.err.Error(), "bigquery") {
		t.Errorf("unknown --from error = %v", res.err)
	}
}

func TestCLI_HelpListsAllDialects(t *testing.T) {
	res := runCLI(t, nil, "--help")
	for _, want := range []string{"generic", "BigQuery", "Redshift", "ClickHouse"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("root help does not mention %s", want)
		}
	}
	res = runCLI(t, nil, "validate", "--help")
	for _, want := range []string{"aliases:", "mssql", "tsql", "sqlite3", "pg"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("validate help does not mention %q", want)
		}
	}
	res = runCLI(t, nil, "validate", "--list-dialects")
	if !strings.Contains(res.stdout, "# alias mssql = sqlserver") || !strings.Contains(res.stdout, "\nbigquery\n") {
		t.Errorf("--list-dialects output:\n%s", res.stdout)
	}
}

// TestCLI_InlineAndStdinStatements checks that inline SQL and stdin starting
// with any statement word, a comment or "(" reaches the parser.
func TestCLI_InlineAndStdinStatements(t *testing.T) {
	type input struct{ dialect, sql string }
	inputs := []input{
		{"generic", "COMMIT;"},
		{"generic", "BEGIN"},
		{"generic", "VALUES (1), (2)"},
		{"generic", "(SELECT 1) UNION (SELECT 2)"},
		{"generic", "SAVEPOINT s1"},
		{"postgresql", "CALL p(1, 'x')"},
		{"postgresql", "DO $$ BEGIN PERFORM 1; END $$"},
		{"postgresql", "COPY t FROM STDIN"},
		{"postgresql", "SET search_path = a"},
		{"postgresql", "GRANT SELECT ON t TO r"},
		{"snowflake", "GRANT SELECT ON t TO ROLE r;"},
		{"snowflake", "USE WAREHOUSE w"},
		{"clickhouse", "SYSTEM FLUSH LOGS"},
		{"clickhouse", "OPTIMIZE TABLE t"},
		{"redshift", "VACUUM t"},
		{"generic", "-- c\nSELECT 1"},
		{"sqlserver", "BEGIN SELECT a FROM t1; END"},
	}
	for _, in := range inputs {
		for _, cmd := range []string{"validate", "parse"} {
			if strings.HasPrefix(in.sql, "--") {
				continue // cobra would read a leading "--" as a flag; covered through stdin
			}
			t.Run("inline/"+cmd+"/"+in.sql, func(t *testing.T) {
				res := runCLI(t, nil, cmd, "--dialect", in.dialect, in.sql)
				if res.err != nil {
					t.Fatalf("%s %q (%s): %v", cmd, in.sql, in.dialect, res.err)
				}
			})
		}
		t.Run("inline/analyze/"+in.sql, func(t *testing.T) {
			if strings.HasPrefix(in.sql, "--") {
				t.Skip("leading -- is a flag for cobra")
			}
			res := runCLI(t, nil, "analyze", "--dialect", in.dialect, in.sql)
			if res.err != nil && (strings.Contains(res.err.Error(), "file not found") ||
				strings.Contains(res.err.Error(), "does not appear")) {
				t.Fatalf("analyze %q misdetected: %v", in.sql, res.err)
			}
		})
		for _, cmd := range []string{"parse", "analyze"} {
			t.Run("stdin/"+cmd+"/"+in.sql, func(t *testing.T) {
				stdin := in.sql + "\n"
				res := runCLI(t, &stdin, cmd, "--dialect", in.dialect)
				if res.err != nil && cmd == "parse" {
					t.Fatalf("stdin %q: %v", in.sql, res.err)
				}
			})
		}
	}
}

func TestCLI_InlineDetectionRealResults(t *testing.T) {
	for _, cmd := range []string{"validate", "parse"} {
		if res := runCLI(t, nil, cmd, "--dialect", "generic", "COMMIT;"); res.err != nil {
			t.Errorf("%s COMMIT;: %v", cmd, res.err)
		}
		stdin := "-- c\nSELECT 1\n"
		if res := runCLI(t, &stdin, cmd); res.err != nil && cmd == "parse" {
			t.Errorf("parse of commented stdin: %v", res.err)
		}
	}
	stdin := "BEGIN SELECT a FROM t1; END\n"
	if res := runCLI(t, &stdin, "analyze", "--dialect", "sqlserver"); res.err != nil {
		t.Errorf("analyze of T-SQL BEGIN block on stdin: %v", res.err)
	}
}

func TestCLI_InlineDetectionNegatives(t *testing.T) {
	// A path-looking argument that does not exist is a file error.
	for _, cmd := range []string{"parse", "validate", "format", "lint"} {
		res := runCLI(t, nil, cmd, "missing/dir/x.sql")
		if res.err == nil || strings.Contains(res.err.Error(), "syntax") {
			t.Errorf("%s missing path: err = %v, want a file error", cmd, res.err)
		}
	}
	res := runCLI(t, nil, "parse", "missing/dir/x.sql")
	if res.err == nil || !strings.Contains(res.err.Error(), "file not found") {
		t.Errorf("parse missing path: err = %v, want file not found", res.err)
	}
	// Anything else is SQL: a plain word reaches the parser and gets a
	// positioned error, not a detection error.
	for _, in := range []string{"plainword", "SELEC * FROM t", "hello world"} {
		res = runCLI(t, nil, "parse", in)
		if res.err == nil || strings.Contains(res.err.Error(), "does not appear to be valid SQL") ||
			strings.Contains(res.err.Error(), "file not found") {
			t.Errorf("parse %q: err = %v, want a parser error", in, res.err)
		}
	}
	// ClickHouse: a typo'd first keyword is reported with a position.
	res = runCLI(t, nil, "parse", "--dialect", "clickhouse", "SYSTM FLUSH LOGS")
	if res.err == nil || !strings.Contains(res.err.Error(), "line 1") {
		t.Errorf("clickhouse typo: err = %v, want a positioned parse error", res.err)
	}
}
