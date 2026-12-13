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

package gosqlx_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Every library entry point that takes a dialect name resolves it with
// keywords.ResolveDialect: other casings and the aliases behave exactly like
// the canonical name, and an unknown name is an error.
func TestLibraryEntryPointsUseTheOneResolver(t *testing.T) {
	const sql = "SELECT TOP 5 [id] FROM t"
	canon := keywords.DialectSQLServer
	for _, alias := range []keywords.SQLDialect{"MSSQL", "tsql", "sql-server", "SqlServer", " sqlserver "} {
		tree, err := gosqlx.ParseWithDialect(sql, alias)
		if err != nil {
			t.Fatalf("ParseWithDialect(%q): %v", alias, err)
		}
		if tree == nil || len(tree.Statements) != 1 {
			t.Fatalf("ParseWithDialect(%q): %v", alias, tree)
		}
		want, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), canon)
		if err != nil {
			t.Fatal(err)
		}
		got, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), alias)
		if err != nil || got != want {
			t.Errorf("FormatWithDialect(%q) = %q, %v; want %q", alias, got, err, want)
		}
		if _, err := gosqlx.LintWithDialect(sql, alias); err != nil {
			t.Errorf("LintWithDialect(%q): %v", alias, err)
		}
		wantFP, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: canon})
		if err != nil {
			t.Fatal(err)
		}
		gotFP, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: alias})
		if err != nil || gotFP != wantFP {
			t.Errorf("fingerprint with %q = %q, %v; want %q", alias, gotFP, err, wantFP)
		}
		if _, err := gosqlx.ParseTree(t.Context(), sql, gosqlx.WithDialect(string(alias))); err != nil {
			t.Errorf("ParseTree WithDialect(%q): %v", alias, err)
		}
	}
	if out, err := transpiler.Transpile("SELECT a FROM t LIMIT 5", "PG", "MSSQL"); err != nil || out == "" {
		t.Errorf("Transpile with aliases: %q, %v", out, err)
	}

	if _, err := gosqlx.ParseWithDialect(sql, "nosuchdb"); !errors.Is(err, gosqlx.ErrUnsupportedDialect) {
		t.Errorf("ParseWithDialect(unknown) = %v, want ErrUnsupportedDialect", err)
	}
	if _, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), "nosuchdb"); !errors.Is(err, gosqlx.ErrUnsupportedDialect) {
		t.Errorf("FormatWithDialect(unknown) = %v, want ErrUnsupportedDialect", err)
	}
	if _, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: "nosuchdb"}); err == nil {
		t.Error("fingerprint with an unknown dialect must fail")
	}
	if _, err := transpiler.Transpile(sql, "sqlserver", "nosuchdb"); err == nil {
		t.Error("Transpile to an unknown dialect must fail")
	}
}
