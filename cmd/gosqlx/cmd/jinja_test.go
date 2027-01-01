// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"strings"
	"testing"
)

const jinjaModel = "{{ config() }}\nselect id from {{ ref('x') }} where id = :id;  \n"

func TestJinjaCommands(t *testing.T) {
	chdirWithConfig(t, "")
	if err := os.WriteFile("model.sql", []byte(jinjaModel), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"validate", "format", "lint"} {
		if res := runCLI(t, nil, cmd, "--params", "model.sql"); res.err == nil {
			t.Errorf("%s accepted template by default", cmd)
		}
		for _, d := range []string{"postgresql", "snowflake", "redshift", "bigquery"} {
			for _, in := range []struct {
				arg   string
				stdin *string
			}{{"model.sql", nil}, {jinjaModel, nil}, {"-", new(jinjaModel)}} {
				res := runCLI(t, in.stdin, cmd, "--jinja", "--params", "--dialect", d, in.arg)
				if res.err != nil {
					t.Errorf("%s %s: %v %s", cmd, d, res.err, res.stderr)
				}
				if cmd == "format" && (!strings.Contains(res.stdout, "{{ ref('x') }}") || !strings.Contains(res.stdout, "= :id")) {
					t.Errorf("formatted %q", res.stdout)
				}
			}
		}
	}
}

func TestJinjaConfig(t *testing.T) {
	chdirWithConfig(t, "validate:\n  params: true\n  jinja: true\n  dialect: postgresql\n")
	for _, cmd := range []string{"validate", "format", "lint"} {
		if res := runCLI(t, nil, cmd, jinjaModel); res.err != nil {
			t.Errorf("%s: %v", cmd, res.err)
		}
		if res := runCLI(t, nil, cmd, "--jinja=false", jinjaModel); res.err == nil {
			t.Errorf("%s ignored override", cmd)
		}
	}
	defer resetCLIFlags()
	for _, enabled := range []bool{true, false} {
		resetCLIFlags()
		if !enabled {
			if err := watchCmd.Flags().Set("jinja", "false"); err != nil {
				t.Fatal(err)
			}
		}
		fw, err := newWatcherFromCommand(watchCmd)
		if err != nil {
			t.Fatal(err)
		}
		if fw.opts.ValidatorOpts.Jinja != enabled || fw.opts.FormatterOpts.Jinja != enabled {
			t.Errorf("watch ignored jinja=%t", enabled)
		}
	}
}

func TestJinjaFileEdits(t *testing.T) {
	chdirWithConfig(t, "")
	for _, cmd := range [][]string{{"format", "-i"}, {"lint", "--auto-fix"}} {
		for _, src := range []string{jinjaModel, "select id from {{ broken  \n"} {
			if err := os.WriteFile("model.sql", []byte(src), 0600); err != nil {
				t.Fatal(err)
			}
			res := runCLI(t, nil, cmd[0], cmd[1], "--jinja", "--params", "model.sql")
			got, err := os.ReadFile("model.sql")
			if err != nil {
				t.Fatal(err)
			}
			if src != jinjaModel {
				if res.err == nil || string(got) != src {
					t.Errorf("%s bad template: %q, %v", cmd[0], got, res.err)
				}
				continue
			}
			want := "{{ config() }} SELECT id FROM {{ ref('x') }} WHERE id = :id"
			if cmd[0] == "lint" {
				want += ";"
			}
			if res.err != nil || strings.Join(strings.Fields(string(got)), " ") != want {
				t.Errorf("%s: %q, %v %s", cmd[0], got, res.err, res.stderr)
			}
		}
	}
}

func TestJinjaMacroFile(t *testing.T) {
	chdirWithConfig(t, "")
	const sql = "{%- macro x() -%}\r\n  {{ return(1) }}\r\n{%- endmacro -%}"
	if err := os.WriteFile("macro.sql", []byte(sql), 0600); err != nil {
		t.Fatal(err)
	}
	if res := runCLI(t, nil, "format", "--jinja", "-i", "macro.sql"); res.err != nil {
		t.Fatal(res.err)
	}
	if got, err := os.ReadFile("macro.sql"); err != nil || string(got) != sql {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestJinjaTextFixes(t *testing.T) {
	chdirWithConfig(t, "")
	for _, input := range []string{"-", jinjaModel} {
		res := runCLI(t, new(jinjaModel), "lint", "--auto-fix", "--params", "--jinja", input)
		if res.err != nil || !strings.Contains(res.stdout, "SELECT id FROM {{ ref('x') }} WHERE id = :id;\n") {
			t.Errorf("%q: %s %v", input, res.stdout, res.err)
		}
	}
}

// TestJinjaFixSkipsUnsafe checks that a correction that cannot be made next to
// a construct does not stop the others.
func TestJinjaFixSkipsUnsafe(t *testing.T) {
	chdirWithConfig(t, "")
	for _, tc := range []struct{ name, sql, want string }{
		{
			"leading comma",
			"select\n    a\n    , b\n  {% for c in d %}\n  , {{ c }}\n  {% endfor %}\nfrom {{ ref('t') }}  \n",
			"SELECT\n    a,\n    b\n  {% for c in d %}\n    , {{ c }}\n  {% endfor %}\nFROM {{ ref('t') }}\n",
		},
		{
			"OR instead of IN",
			"select a from t where (k = 1 or k = 2 or k = 3) and {% if x %} id = 2 or id = 3 or id = 4 {% endif %}  \n",
			"SELECT a FROM t WHERE (k IN (1, 2, 3)) AND {% if x %} id = 2 OR id = 3 OR id = 4 {% endif %}\n",
		},
		{
			"operator after OR chain",
			"select a from t where id = 1 or id = 2 or id = 3 {{ extra }}  \n",
			"SELECT a FROM t WHERE id = 1 OR id = 2 OR id = 3 {{ extra }}\n",
		},
		{
			"operator before OR chain",
			"select a from t where {{ p }} id = 1 or id = 2 or id = 3  \n",
			"SELECT a FROM t WHERE {{ p }} id = 1 OR id = 2 OR id = 3\n",
		},
		{
			"operator read as an alias",
			"select id = 1 or id = 2 or id = 3 {{ e }}, b from t\n",
			"SELECT id = 1 OR id = 2 OR id = 3 {{ e }}, b FROM t\n",
		},
		{
			"value after OR chain",
			"select a from t where id = 1 or id = 2 or id = 3 and {{ e }}\n",
			"SELECT a FROM t WHERE id = 1 OR id = 2 OR id = 3 AND {{ e }}\n",
		},
		{
			"value next to AND",
			"select a from t where {{ e }} and (id = 1 or id = 2 or id = 3)\n",
			"SELECT a FROM t WHERE {{ e }} AND (id IN (1, 2, 3))\n",
		},
		{
			"parentheses around OR chain",
			"select a from t where {{ p }} (id = 1 or id = 2 or id = 3) {{ q }} order by a\n",
			"SELECT a FROM t WHERE {{ p }} (id IN (1, 2, 3)) {{ q }} ORDER BY a\n",
		},
		{
			"construct in another clause",
			"select a {{ x }} from t where id = 1 or id = 2 or id = 3 order by {{ y }}\n",
			"SELECT a {{ x }} FROM t WHERE id IN (1, 2, 3) ORDER BY {{ y }}\n",
		},
	} {
		if err := os.WriteFile("model.sql", []byte(tc.sql), 0600); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, nil, "lint", "--jinja", "--profile", "full", "--auto-fix", "model.sql")
		got, err := os.ReadFile("model.sql")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.stderr+res.stdout, "Cannot fix") || string(got) != tc.want {
			t.Errorf("%s: got %q\nwant %q\n%s", tc.name, got, tc.want, res.stderr)
		}
	}
}
