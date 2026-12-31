// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestJinjaModels(t *testing.T) {
	const macro = "{%- macro build(name) -%}\r\n  invalid SQL {{ name }}\r\n{%- endmacro -%}\r\n"
	models := []string{
		"{{ config(materialized='incremental') }}\nselect id, '{{ var(\"d\") }}' as d from {{ ref('sales') }}\n{% if is_incremental() %}\nwhere id > (select max(id) from {{ this }})\n{% endif %}",
		"select id, {% if var('test') %}foo{% else %}bar{% endif %} as val from {{ source('prod','sales') }}",
		"{# columns #}\nselect\n{% for col in cols %}\n{{ col }}{% if not loop.last %},{% endif %}\n{% endfor %}\nfrom tbl",
		"with x as ({{ build() }}) select * from x",
		"{% for t in tables %}\nselect * from {{ref(t)}}\n{% if not loop.last %}union all{% endif %}\n{% endfor %}",
		"{% snapshot snap %}\n{{config(unique_key='id')}}\nselect * from {{ ref('x') }}\n{% endsnapshot %}",
		macro,
		"select {{\r\n    var('x')\r\n  }} as x from {{ source(\r\n    'p', 't') }}",
		"select '{{ var('d') }}', stg_{{ x }}_a from {{ a }}{{ b }}",
		"select a{% if cond %}bc{% endif %}d from foo",
		"select id {%- if var('x') -%}, x {%- endif -%} from tbl",
		"select {{ var('q') }} as q from {{ ref('x') }} where id = :id and b = %s",
	}
	constructs := regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}`)
	for _, d := range []keywords.SQLDialect{"postgresql", "snowflake", "bigquery", "redshift"} {
		for _, sql := range models {
			opts := []Option{WithDialect(string(d)), WithJinja(), WithParameters()}
			tree, err := ParseTree(context.Background(), sql, opts...)
			if err != nil {
				t.Errorf("%s tree %q: %v", d, sql, err)
			} else {
				tree.Release()
			}
			result, err := LintWithOptions(sql, opts...)
			if err != nil {
				t.Errorf("%s lint %q: %v", d, sql, err)
			} else {
				for _, v := range result.Violations {
					if strings.Contains(strings.ToLower(v.Message+v.Line+v.Suggestion), "zj") {
						t.Errorf("masked diagnostic: %+v", v)
					}
				}
			}
			for _, indent := range []int{0, 2} {
				format := FormatOptions{IndentSize: indent, UppercaseKeywords: true, Jinja: true, Parameters: true}
				out, err := FormatWithDialect(sql, format, d)
				if err != nil {
					t.Errorf("%s format %q: %v", d, sql, err)
					continue
				}
				if !slices.Equal(constructs.FindAllString(sql, -1), constructs.FindAllString(out, -1)) || sql == macro && out != sql {
					t.Errorf("%s changed template: %q -> %q", d, sql, out)
				}
				again, err := FormatWithDialect(out, format, d)
				if err != nil || again != out {
					t.Errorf("%s second format: %q -> %q, %v", d, out, again, err)
				}
			}
		}
	}
}

func TestJinjaTreeAndLint(t *testing.T) {
	const src = "{{ config() }}\nselect {{ var('id') }} from {{ ref('users') }}  "
	tree, err := ParseTree(context.Background(), src, WithComments(), WithJinja())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	if !slices.Contains(tree.Tables(), "{{ ref('users') }}") || !slices.Contains(tree.Columns(), "{{ var('id') }}") {
		t.Errorf("columns %v, tables %v", tree.Columns(), tree.Tables())
	}
	if c := tree.Raw().Comments; len(c) != 1 || c[0].Text != "{{ config() }}" {
		t.Errorf("comments: %+v", c)
	}
	result, err := LintWithOptions(src, WithJinja())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Violations) == 0 {
		t.Fatal("missing findings")
	}
	for _, v := range result.Violations {
		if v.Location.Line != 2 || v.Line != strings.Split(src, "\n")[1] {
			t.Errorf("wrong source: %+v", v)
		}
	}
	if _, err := Format(src, FormatOptions{}); err == nil {
		t.Error("formatted without Jinja")
	}
	if _, err := ParseTree(context.Background(), src); err == nil {
		t.Error("parsed without Jinja")
	}
}

func TestJinjaTreeMultilineComments(t *testing.T) {
	const src = "/* keep */\nselect {{\r\n  var('abc') }} from {{\n  ref('x') }} {# end #}"
	tree, err := ParseTree(context.Background(), src, WithComments(), WithJinja())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	if c := tree.Raw().Comments; len(c) != 2 || c[0].Text != "/* keep */" || c[1].Text != "{# end #}" {
		t.Errorf("comments: %+v", c)
	}
	if !slices.Contains(tree.Tables(), "{{\n  ref('x') }}") {
		t.Errorf("tables %v", tree.Tables())
	}
}

// Formatting may change only the case and the spacing of the SQL around the
// constructs: what a construct stands for is unknown.
func TestJinjaKeepsSQL(t *testing.T) {
	squash := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	for _, sql := range []string{
		"select id {{ extra() }} from t",
		"select {{ 'distinct' if x }} id from t",
		"select id {% if x %} {{ extra() }} {% endif %} from t",
		"select * from a {{ side }} join b on a.i = b.i",
		"select * from a {% for z in y %}{% if loop.first %}left{% endif %}{% endfor %} join b on a.i = b.i",
		"select a as {{ b }}, sum(x) {{ c }} from t {{ d }}",
		"select \"{{ q }}\", \"a{{ q }}b\", t.\"{{ c }}\" from t",
		"select ({{ a }}), -({{ b }}), not ({{ c }}) from ({{ sql }}) q where ({{ x }}) and (a or {{ y }})",
		"select {% if a %}distinct{% endif %} id {%- for m in ms %} , sum({{ m }}) as {{ m }}_total {%- endfor %} from {{ ref('o') }}",
		"select {% for c in cs %} {{ c }} as {{ c }}_x{{ \",\" if not loop.last }} {% endfor %} from t",
		"with a as (select 1 as id) {% if x %}, b as (select 2 as id) {% endif %} select * from a {% if x %} union all select * from b {% endif %}",
		"insert into {{ this }} ({{ cols }}) values ({{ vals }})",
	} {
		for _, d := range []keywords.SQLDialect{"postgresql", "snowflake", "redshift", "sqlserver"} {
			out, err := FormatWithDialect(sql, FormatOptions{UppercaseKeywords: true, Jinja: true}, d)
			if err != nil {
				t.Errorf("%s: %q: %v", d, sql, err)
			} else if squash(out) != squash(sql) {
				t.Errorf("%s: %q became %q", d, sql, out)
			}
		}
	}
	const quotes = `SELECT "{{ a }}", "x {{ b }} y {{ c }}", '{{ d }}' FROM t`
	for _, d := range []keywords.SQLDialect{"bigquery", "mysql"} {
		if out, err := FormatWithDialect(quotes, FormatOptions{Jinja: true}, d); err != nil || squash(out) != squash(quotes) {
			t.Errorf("%s: %q, %v", d, out, err)
		}
	}
	const brackets = "SELECT [{{ x }}], [a_{{ x }}] FROM t"
	if out, err := FormatWithDialect(brackets, FormatOptions{Jinja: true}, "sqlserver"); err != nil || squash(out) != squash(brackets) {
		t.Errorf("%q, %v", out, err)
	}
}

// TestJinjaRequotedNeighbor formats models in which the formatter changes the
// quotes of the token next to a tag.
func TestJinjaRequotedNeighbor(t *testing.T) {
	squash := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{"mysql", "SELECT a {% if x %}, `b` {% endif %} FROM t", "SELECT a {% if x %}, b {% endif %} FROM t"},
		{"bigquery", "SELECT {% for c in d %} `a`, {% endfor %} b FROM t", "SELECT {% for c in d %} a, {% endfor %} b FROM t"},
		{"bigquery", "SELECT a FROM t WHERE b = {% if x %} \"x\" {% else %} \"y\" {% endif %}", "SELECT a FROM t WHERE b = {% if x %} 'x' {% else %} \"y\" {% endif %}"},
		{"bigquery", "SELECT a FROM t WHERE b = {% if x %} \"it's\" {% endif %}", "SELECT a FROM t WHERE b = {% if x %} 'it\\'s' {% endif %}"},
		{"mysql", "SELECT a FROM t WHERE b = {% if x %} 'it\\'s' {% endif %}", "SELECT a FROM t WHERE b = {% if x %} 'it''s' {% endif %}"},
		// What a construct stands for can hold a quote or a backslash, so the
		// literal around it keeps its quotes and escapes.
		{"bigquery", "SELECT \"it's {{ x }}\", \"b\" FROM t", "SELECT \"it's {{ x }}\", 'b' FROM t"},
		{"mysql", "SELECT '\\'{{ x }}', '\\'{{ x }}', 1, '\\'{{ x }}' FROM t", "SELECT '\\'{{ x }}', '\\'{{ x }}', 1, '\\'{{ x }}' FROM t"},
		{"bigquery", "SELECT '{{ x }}\\'', '{{ x }}\\'', 1, '{{ x }}\\'' FROM t", "SELECT '{{ x }}\\'', '{{ x }}\\'', 1, '{{ x }}\\'' FROM t"},
		// A backslash is an ordinary character here.
		{"postgresql", "SELECT split_part(p, '\\', 1) {% if x %}, b {% endif %}, '{{ y }}' FROM {{ ref('t') }}", "SELECT split_part(p, '\\', 1) {% if x %}, b {% endif %}, '{{ y }}' FROM {{ ref('t') }}"},
		{"sqlserver", "SELECT a FROM {{ ref('t') }} WHERE p = 'C:\\' AND q = {{ x }}", "SELECT a FROM {{ ref('t') }} WHERE p = 'C:\\' AND q = {{ x }}"},
		{"oracle", "SELECT 'C:\\' {# c #}, '{{ x }}' FROM t", "SELECT 'C:\\' {# c #}, '{{ x }}' FROM t"},
		{"postgresql", "SELECT $$a\\$$, $$\\{{ x }}\\$$ FROM t", "SELECT 'a\\', $$\\{{ x }}\\$$ FROM t"},
		{"snowflake", "SELECT $$it's {{ x }}\\d$$, 'a' FROM t", "SELECT $$it's {{ x }}\\d$$, 'a' FROM t"},
		{"postgresql", "SELECT $a$ {{ x }}{{ y }} {{ z }}$a$ FROM t", "SELECT $a$ {{ x }}{{ y }} {{ z }}$a$ FROM t"},
		{"oracle", "SELECT q'{a'b {{ x }}}' FROM t", "SELECT q'{a'b {{ x }}}' FROM t"},
		{"postgresql", "SELECT $$x$$ {# c #} FROM t", "SELECT 'x' {# c #} FROM t"},
		{"oracle", "SELECT {# c #} q'[a'b]' {# d #} FROM t", "SELECT {# c #} q'[a'b]' {# d #} FROM t"},
		{"oracle", "SELECT {% for c in cols %} q'[a'b]', {% endfor %} b FROM t", "SELECT {% for c in cols %} q'[a'b]', {% endfor %} b FROM t"},
		{"oracle", "SELECT a FROM t WHERE b = nq'!it's!' {# c #}", "SELECT a FROM t WHERE b = nq'[it's]' {# c #}"},
		{"postgresql", "SELECT a AS \"it's {{ x }}\" FROM t", "SELECT a AS \"it's {{ x }}\" FROM t"},
		{"sqlserver", "SELECT {% if x %} [b], {% endif %} c FROM t", "SELECT {% if x %} b, {% endif %} c FROM t"},
		{"sqlite", "SELECT c {% if x %}, [b] {% endif %} FROM t", "SELECT c {% if x %}, b {% endif %} FROM t"},
	} {
		out, err := FormatWithDialect(tc.sql, FormatOptions{Jinja: true}, tc.dialect)
		if err != nil || squash(out) != squash(tc.want) {
			t.Errorf("%s: %q:\n got %q, %v\nwant %q", tc.dialect, tc.sql, out, err, tc.want)
		}
	}
}
