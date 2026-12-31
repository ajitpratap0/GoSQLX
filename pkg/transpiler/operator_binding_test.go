// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func bindingOutput(t *testing.T, from, to keywords.SQLDialect, sql, want string) {
	t.Helper()
	out, err := Transpile(sql, from, to)
	if err != nil || out != want {
		t.Errorf("%s to %s: %s, got %q (%v), want %q", from, to, sql, out, err, want)
	}
}

func bindingRefusal(t *testing.T, from keywords.SQLDialect, sql, name string) {
	t.Helper()
	for _, to := range []keywords.SQLDialect{dPostgres, dBigQuery, dRedshift} {
		out, err := Transpile(sql, from, to)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s to %s: %s, expected refusal naming %q, got %q (%v)", from, to, sql, name, out, err)
		}
	}
}

func TestOperatorBindingSelectEquals(t *testing.T) {
	bindingOutput(t, dSQLServer, dPostgres, "SELECT n = a FROM t", "SELECT a AS n FROM t")
	bindingOutput(t, dSQLServer, dPostgres, "SELECT DISTINCT TOP 2 n = a FROM t", "SELECT DISTINCT a AS n FROM t LIMIT 2")
	bindingOutput(t, dSQLServer, dSQLServer, "SELECT n = a FROM t", "SELECT n = a FROM t")
	bindingRefusal(t, dSQLServer, "SELECT @p = a FROM t", "SELECT variable assignment")
}
