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
