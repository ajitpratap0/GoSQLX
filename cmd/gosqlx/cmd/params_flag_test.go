// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"strings"
	"testing"
)

const paramsSQL = "SELECT id FROM users WHERE id = :id AND a = %s AND b = %(b)s AND c = ?;\n"

var paramsCommands = [][]string{
	{"validate"},
	{"format"},
	{"lint"},
	{"parse"},
	{"analyze"},
}

func TestParamsFlag(t *testing.T) {
	chdirWithConfig(t, "")
	if err := os.WriteFile("p.sql", []byte(paramsSQL), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range paramsCommands {
		for _, dialect := range []string{"postgresql", "mysql", "sqlserver", "oracle"} {
			for _, in := range []struct {
				name  string
				stdin *string
				arg   string
			}{{"file", nil, "p.sql"}, {"inline", nil, paramsSQL}, {"stdin", new(paramsSQL), "-"}} {
				args := append(append([]string{}, c...), "--dialect", dialect, in.arg)
				if res := runCLI(t, in.stdin, args...); res.err == nil {
					t.Errorf("%v (%s): no error without --params", args, in.name)
				}
				args = append(args, "--params")
				res := runCLI(t, in.stdin, args...)
				if res.err != nil {
					t.Errorf("%v (%s): %v\n%s", args, in.name, res.err, res.stderr)
				}
				if c[0] == "format" {
					for _, p := range []string{"= :id", "= %s", "= %(b)s", "= ?"} {
						if !strings.Contains(res.stdout, p) {
							t.Errorf("%v (%s): output lacks %q:\n%s", args, in.name, p, res.stdout)
						}
					}
				}
			}
		}
	}
}

func TestParamsConfig(t *testing.T) {
	chdirWithConfig(t, "validate:\n  params: true\n  dialect: postgresql\n")
	if err := os.WriteFile("p.sql", []byte(paramsSQL), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range paramsCommands {
		if res := runCLI(t, nil, append(append([]string{}, c...), "p.sql")...); res.err != nil {
			t.Errorf("%v: %v", c, res.err)
		}
		if res := runCLI(t, nil, append(append([]string{}, c...), "--params=false", "p.sql")...); res.err == nil {
			t.Errorf("%v: --params=false does not override the configuration", c)
		}
	}

	for _, mode := range []string{"validate", "format"} {
		cmd := watchCmd
		resetCLIFlags()
		if err := cmd.Flags().Set("mode", mode); err != nil {
			t.Fatal(err)
		}
		fw, err := newWatcherFromCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if fw.opts.ValidatorOpts.HostSyntax == 0 || fw.opts.FormatterOpts.HostSyntax == 0 {
			t.Errorf("watch --mode %s ignores validate.params", mode)
		}
	}
	resetCLIFlags()
}

func TestParamsLintFixAndSecurity(t *testing.T) {
	chdirWithConfig(t, "")
	if err := os.WriteFile("p.sql", []byte("select id from users where id = :id and a like %(a)s;  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := runCLI(t, nil, "lint", "--params", "--auto-fix", "p.sql"); res.err != nil {
		t.Fatalf("%v\n%s", res.err, res.stdout)
	}
	got, err := os.ReadFile("p.sql")
	if err != nil {
		t.Fatal(err)
	}
	if want := "SELECT id FROM users WHERE id = :id AND a LIKE %(a)s;\n"; string(got) != want {
		t.Errorf("fixed to %q, want %q", got, want)
	}
	res := runCLI(t, nil, "lint", "--params", "--security", "p.sql")
	if res.err != nil || strings.Contains(res.stdout, "could not parse") {
		t.Errorf("security scan: %v\n%s", res.err, res.stdout)
	}
}

// The fixing rules and rules with a configured severity read parameters too.
func TestParamsLintFixConfiguredRules(t *testing.T) {
	chdirWithConfig(t, "rules:\n  L007:\n    severity: error\n  L009:\n    severity: error\n    params:\n      as: explicit\n")
	in := "select u.id from users u join orders as o on o.uid = u.id where u.a = :a and o.b = %(c)s\n"
	if err := os.WriteFile("p.sql", []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	res := runCLI(t, nil, "lint", "--params", "--profile", "full", "--auto-fix", "p.sql")
	got, err := os.ReadFile("p.sql")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got); strings.Contains(res.stdout, "Error fixing") || !strings.HasPrefix(s, "SELECT u.id FROM users AS u JOIN orders AS o ON") {
		t.Errorf("fixed to %q\n%s", got, res.stdout)
	}
}
