// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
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

	"github.com/ajitpratap0/GoSQLX/internal/dialectnames"
)

// Every dialect name some entry point accepted before the resolvers were
// unified is accepted by --dialect and by transpile --from/--to, and
// resolves to the same canonical dialect.
func TestCLI_DialectAliasUnion(t *testing.T) {
	for _, n := range dialectnames.Accepted {
		name := n.Name
		if err := normalizeDialectFlag(&name); err != nil || name != n.Canonical {
			t.Errorf("--dialect %q resolved to %q, %v; want %q", n.Name, name, err, n.Canonical)
		}
		if d, err := parseDialectFlag(n.Name); err != nil || string(d) != n.Canonical {
			t.Errorf("transpile flag %q resolved to %q, %v; want %q", n.Name, d, err, n.Canonical)
		}
	}
	for _, name := range []string{"ch", "bq", "ansi", "standard", "plsql", "pl/sql", "sql_server"} {
		res := runCLI(t, nil, "validate", "--dialect", name, "SELECT 1")
		if res.err != nil {
			t.Errorf("validate --dialect %s: %v", name, res.err)
		}
	}
}

// pkg/transpiler supports BigQuery as a source and a target, so the CLI
// transpile command lists and accepts it.
func TestCLI_TranspileBigQuery(t *testing.T) {
	if !strings.Contains(transpileCmd.Flags().Lookup("from").Usage, "bigquery") ||
		!strings.Contains(transpileCmd.Flags().Lookup("to").Usage, "bigquery") ||
		!strings.Contains(transpileCmd.Long, "bigquery") {
		t.Fatal("transpile help does not list bigquery")
	}
	cases := []struct{ from, to, want string }{
		{"bigquery", "postgres", "SELECT a FROM t LIMIT 5"},
		{"postgres", "bigquery", "SELECT a FROM t LIMIT 5"},
		{"bq", "pg", "SELECT a FROM t LIMIT 5"},
	}
	for _, c := range cases {
		res := runCLI(t, nil, "transpile", "--from", c.from, "--to", c.to, "SELECT a FROM t LIMIT 5")
		if res.err != nil {
			t.Fatalf("transpile --from %s --to %s: %v", c.from, c.to, res.err)
		}
		if got := strings.TrimSpace(res.stdout); got != c.want {
			t.Errorf("transpile --from %s --to %s = %q; want %q", c.from, c.to, got, c.want)
		}
	}
}
