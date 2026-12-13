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

package keywords

import (
	"errors"
	"strings"
	"testing"
)

func TestResolveDialect(t *testing.T) {
	tests := []struct {
		in   string
		want SQLDialect
	}{
		{"", ""},
		{"postgresql", DialectPostgreSQL},
		{"PostgreSQL", DialectPostgreSQL},
		{" POSTGRESQL ", DialectPostgreSQL},
		{"postgres", DialectPostgreSQL},
		{"PG", DialectPostgreSQL},
		{"mssql", DialectSQLServer},
		{"TSQL", DialectSQLServer},
		{"sql-server", DialectSQLServer},
		{"SqlServer", DialectSQLServer},
		{"sqlite3", DialectSQLite},
		{"generic", DialectGeneric},
		{"BigQuery", DialectBigQuery},
		{"redshift", DialectRedshift},
		{"ClickHouse", DialectClickHouse},
	}
	for _, tt := range tests {
		got, err := ResolveDialect(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ResolveDialect(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	for _, d := range AllDialects() {
		if got, err := ResolveDialect(strings.ToUpper(string(d))); err != nil || got != d {
			t.Errorf("ResolveDialect(%q) = %q, %v; want %q", strings.ToUpper(string(d)), got, err, d)
		}
	}
}

func TestResolveDialectUnknown(t *testing.T) {
	_, err := ResolveDialect("fakesql")
	var ud *UnknownDialectError
	if !errors.As(err, &ud) || ud.Name != "fakesql" {
		t.Fatalf("err = %v, want *UnknownDialectError for fakesql", err)
	}
	for _, want := range append(DialectNames(), DialectAliases()...) {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not list %q", err, want)
		}
	}
	for _, alias := range DialectAliases() {
		target, ok := DialectAliasTarget(strings.ToUpper(alias))
		if !ok || !IsValidDialect(string(target)) {
			t.Errorf("alias %q target %q ok=%v", alias, target, ok)
		}
	}
}

// TestResolveDialectCanonicalFastPath pins the assumption of ResolveDialect's
// fast path: no canonical dialect name is also an alias key, so returning a
// canonical name unchanged is what the alias lookup would give.
func TestResolveDialectCanonicalFastPath(t *testing.T) {
	for _, d := range AllDialects() {
		if target, ok := DialectAliasTarget(string(d)); ok && target != d {
			t.Errorf("canonical dialect %q is an alias of %q", d, target)
		}
		got, err := ResolveDialect(string(d))
		if err != nil || got != d {
			t.Errorf("ResolveDialect(%q) = %q, %v; want %q", d, got, err, d)
		}
	}
}
