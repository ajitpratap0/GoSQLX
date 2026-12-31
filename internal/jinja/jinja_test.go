// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	sqlerr "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

func parse(t *testing.T, s string) *Template {
	t.Helper()
	m, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.Restore(m.Mask()); err != nil || got != s {
		t.Fatalf("round trip %q via %q: %q, %v", s, m.Mask(), got, err)
	}
	return m
}

func TestRoles(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		roles []role
	}{
		{"{{ config(a='}}') }} select stg_{{x}}_a, {{a}}{{b}} from {{ ref('x') }}", []role{comment, name, name, name}},
		{"select '{{ var('d') }}', \"{{ var(\"a\") }}\", `{{ x }}`, $body$ {{ f('$body$') }} $body$, $$ {% tag %} $$", []role{text, text, text, text, text}},
		{"/* {{ no }} */ -- {% ignore %}\nselect {{ foo({'x': 'y'}) }}; {{ config() }}", []role{name, comment}},
		{"select {{\r\n  ref('a') }}\r\n{# a\r\nb #} {% if x %}from t{% endif %}", []role{name, comment, comment, comment}},
		{"select zj0, ZJ1, '{{ loop.last }}', {{ var('loop.first') }}", []role{text, name}},
		{"{% set x='=' %}select 1{% endset %}", []role{comment, comment}},
	} {
		m := parse(t, tc.sql)
		if len(m.parts) != len(tc.roles) {
			t.Fatalf("%q: %+v", tc.sql, m.parts)
		}
		for i, r := range tc.roles {
			if p := m.parts[i]; p.role != r {
				t.Errorf("%q: part %d: %v want %v", tc.sql, i, p.role, r)
			}
		}
		if len(m.sql) != len(tc.sql) {
			t.Fatalf("%q -> %q", tc.sql, m.sql)
		}
		for i, c := range []byte(tc.sql) {
			if (c == '\n' || c == '\r') && c != m.sql[i] {
				t.Errorf("moved newline: %q", m.sql)
			}
		}
		if strings.Contains(strings.ToLower(tc.sql), m.marker) {
			t.Fatal("marker collision")
		}
	}
}

func TestRegions(t *testing.T) {
	for _, tag := range []string{"macro", "call", "filter", "test", "materialization", "set", "raw", "if"} {
		src := "{%- " + tag + " x -%}\n{{ foo() }}{% if y %}bad!{% endif %}\n{%- end" + tag + " -%}"
		if tag == "if" {
			src = strings.Replace(src, "if x", "if not loop.last", 1)
		}
		if tag == "raw" {
			src = strings.Replace(src, "foo() }}", "unclosed", 1)
		}
		m := parse(t, src)
		if len(m.parts) != 1 || m.parts[0].role != comment || !strings.HasPrefix(m.sql, "/*") || !strings.HasSuffix(m.sql, "*/") {
			t.Errorf("%s: %q", tag, m.sql)
		}
	}
	for _, tag := range []string{"if", "for"} {
		for _, branch := range []string{"elif x", "else"} {
			body := "{% " + branch + " %}{{ discarded }} {% if x %}b{% endif %}{% else %}c{% end" + tag + " %}"
			m := parse(t, "{% "+tag+" x %}SELECT {{ keep }}"+body+" FROM t")
			if len(m.parts) != 3 || m.src[m.parts[2].start:m.parts[2].end] != body {
				t.Errorf("branch %q: %+v", body, m.parts)
			}
		}
	}
	m := parse(t, "select a {{ ',' if not loop.last }} {{ loop.first }}")
	for _, p := range m.parts {
		if p.role != comment {
			t.Errorf("not hidden: %+v", p)
		}
	}
}

func at(col int) error {
	return sqlerr.NewError(sqlerr.ErrCodeUnexpectedToken, "syntax", models.Location{Line: 1, Column: col})
}
func TestResolveRoles(t *testing.T) {
	m := parse(t, "with a as ({{ macro_a() }}), b as ({{ macro_b() }}) select * from a")
	err := m.Resolve(func(s string) error {
		for i, x := range m.masks {
			if !strings.HasPrefix(s[x.start:], "SELECT ") {
				return fmt.Errorf("CTE %d: %w", i, at(x.start+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out := strings.ReplaceAll(m.Mask(), "SELECT ", "select\r\n ")
	if got, err := m.Restore(out); err != nil || got != m.src {
		t.Fatalf("query: %q %v", got, err)
	}
	for _, tc := range []struct {
		sql  string
		want role
	}{{"{{ expr() }}", name}, {"select x {{ expr() }}", comment}} {
		m := parse(t, tc.sql)
		err := m.Resolve(func(string) error {
			if m.parts[0].role == tc.want {
				return nil
			}
			return at(m.masks[0].end + 1)
		})
		if err != nil || m.parts[0].role != tc.want {
			t.Errorf("%q: %v", tc.sql, err)
		}
	}
}

func TestResolveBlocksAndFailure(t *testing.T) {
	m := parse(t, "{% if x %}select a {% for x in xs %}BAD{% endfor %} from t{% endif %}")
	err := m.Resolve(func(s string) error {
		if i := strings.Index(s, "BAD"); i >= 0 {
			return at(i + 1)
		}
		return nil
	})
	if err != nil || !strings.Contains(m.sql, "select a") || len(m.parts) != 3 {
		t.Fatalf("%s, %v", m.sql, err)
	}
	m = parse(t, "select "+strings.Repeat("{{ value }}, ", 80))
	first := at(8)
	tries, last := 0, ""
	err = m.Resolve(func(s string) error {
		tries++
		last = s
		if tries == 1 {
			return first
		}
		return at(m.masks[tries/2].start + 1)
	})
	if err == nil || tries != maxTries || m.Mask() != last {
		t.Errorf("failure: %d tries, %v", tries, err)
	}
	// Nothing to reinterpret: the first error stands.
	m, tries = parse(t, "select a {# c #} x y"), 0
	if err = m.Resolve(func(string) error { tries++; return first }); err != first || tries != 1 {
		t.Errorf("no candidate: %d tries, %v", tries, err)
	}
	// Hiding a block must not hide an error inside it.
	m = parse(t, "select a {% if x %} BAD {% endif %} WORSE")
	err = m.Resolve(func(s string) error {
		if i := strings.Index(s, "BAD"); i >= 0 {
			return at(i + 1)
		}
		return at(strings.Index(s, "WORSE") + 1)
	})
	if want := strings.Index(m.src, "BAD"); m.position(err) != want {
		t.Errorf("error at %d, want %d", m.position(err), want)
	}
}

func TestHiddenBlocksAreNotSQL(t *testing.T) {
	src := "{% macro m() %}{% if x %} it's {{ a }} {% else %} it's {% endif %}{% endmacro %}\nselect 1"
	if m := parse(t, src); len(m.parts) != 1 || !strings.HasSuffix(m.sql, "*/\nselect 1") {
		t.Errorf("%q: %d parts", m.sql, len(m.parts))
	}
	src = "/* a /* b */ select {{ x }}" // no nested end: one comment, one expression
	if m := parse(t, src); len(m.parts) != 1 {
		t.Errorf("%q: %d parts", m.sql, len(m.parts))
	}
}

func TestRestoreChecks(t *testing.T) {
	m := parse(t, "select {{ first }} {% if x %} from {{ second }} {% endif %}")
	a, b, tag := m.masks[0].value, m.masks[2].value, m.masks[1].value
	for _, bad := range []string{
		strings.Replace(m.sql, a, "", 1), m.sql + b,
		strings.NewReplacer(a, b, b, a).Replace(m.sql),
		strings.Replace(m.sql, tag+" from", "from "+tag, 1),
		strings.Replace(m.sql, "from", "where", 1),
	} {
		if out, err := m.Restore(bad); err == nil || out != "" {
			t.Errorf("accepted %q as %q", bad, out)
		}
	}
	good := strings.Replace(strings.ToUpper(m.sql), " FROM", " AS INNER OUTER FROM", 1) + ";"
	if got, err := m.Restore(good); err != nil || !strings.Contains(got, "{{ first }}") {
		t.Fatalf("%q, %v", got, err)
	}
	m = parse(t, "select pre{% if x %}mid{% endif %}post")
	if got, err := m.Restore(strings.NewReplacer("/*", " /*", "*/", "*/ ").Replace(m.sql)); err != nil || got != m.src {
		t.Fatalf("detached: %q, %v", got, err)
	}
}

func TestUnterminated(t *testing.T) {
	_, err := Parse("select\r\n  {{ fn('}}')")
	var e *sqlerr.Error
	if !errors.As(err, &e) || e.Location != (models.Location{Line: 2, Column: 3}) {
		t.Fatalf("%v", err)
	}
}

func TestBlockWithoutPartner(t *testing.T) {
	for _, tc := range []struct {
		sql, want string
		col       int
	}{
		{"{% if x %} select 1", "if without endif", 1},
		{"select 1 {% endif %}", "endif without if", 10},
		{"{% if a %}select 1{% for x in y %}{% endif %}", "for without endfor", 19},
		{"{% macro m() %} select 1", "macro without endmacro", 1},
		{"{% set x %} select 1", "set without endset", 1},
		{"{% if a %}{% if b %}{% endif %} select 1", "if without endif", 1},
	} {
		_, err := Parse(tc.sql)
		var e *sqlerr.Error
		if !errors.As(err, &e) || !strings.Contains(e.Message, tc.want) || e.Location != (models.Location{Line: 1, Column: tc.col}) {
			t.Errorf("%q: %v", tc.sql, err)
		}
	}
	for _, sql := range []string{
		"{% if x %} select 1 {% endif %}", "{% set x = 1 %} select 1",
		"{% set x | f(a=1) %}select 1{% endset %} select 1",
		"{% raw %}{% if %}{% endraw %} select 1", "{# {% if x %} #} select 1",
		// Jinja also runs a tag that stands in a SQL comment or literal.
		"{% if x %} select 1 -- {% endif %}", "select '{% if x %}a' {% endif %}",
		"-- {% if x %}\nselect 1\n{% endif %}",
	} {
		if _, err := Parse(sql); err != nil {
			t.Errorf("%q: %v", sql, err)
		}
	}
}

func TestSameToken(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"`b`", "b", true}, {`"b"`, "b", true}, {"[b]", "b", true}, {"[order id]", `"order id"`, true},
		{`"x"`, "'x'", true}, {`"it's"`, `'it\'s'`, true}, {`"""x"""`, "'x'", true}, {"'it''s'", `'it\'s'`, true},
		{"'b'", "b", false}, {"b", "'b'", false}, {"`b`", "'b'", false}, {"`b`", "c", false},
		{"", "b", false}, {"''", "", false}, {"(", "[", false}, {",", "b", false},
	} {
		if got := sameToken(tc.a, tc.b); got != tc.want {
			t.Errorf("sameToken(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

func FuzzRestore(f *testing.F) {
	for _, s := range []string{"select 1", "select {{x}}", "{{ config() }}\n{% if x %}foo{% else %}bar{% endif %}", "'{{ var('a') }}'", "{#\r\n#}select a{{x}}{{y}}", "{{\n}}", "a{% x %}b", "{{00}}0{%%}0", "x{%%}x{{\n}}", "as{% x %}as ", "select \xff, {{ x }}", "\"a'b{%%}c\"", "q'[a'{{x}}]'", "$a$'{{x}}$a$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, err := Parse(s)
		if err != nil {
			return
		}
		if got, err := m.Restore(m.Mask()); err != nil || got != s {
			t.Fatalf("%q via %q: %q, %v", s, m.Mask(), got, err)
		}
	})
}
