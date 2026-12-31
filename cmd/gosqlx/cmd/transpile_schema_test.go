// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
)

func TestTranspileSchemaFile(t *testing.T) {
	good := writeTemp(t, "schema.sql", "CREATE TABLE nums(a INT, b INT)")
	bad := writeTemp(t, "bad.sql", "CREATE TABLE nums (")
	large := writeTemp(t, "large.sql", "")
	if err := os.Truncate(large, validate.MaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want, problem string }{
		{good, "SELECT a DIV b FROM nums\n", ""},
		{bad, "", "schema: "},
		{large, "", "file too large"},
		{good + ".missing", "", "--schema"},
	} {
		res := runCLI(t, nil, "transpile", "--schema", tc.path, "--from", "postgresql", "--to", "mysql", "SELECT a / b FROM nums")
		if res.stdout != tc.want || tc.problem == "" && res.err != nil || tc.problem != "" && (res.err == nil || !strings.Contains(res.err.Error(), tc.problem)) {
			t.Errorf("schema %q got %q, %v, want %q with problem %q", tc.path, res.stdout, res.err, tc.want, tc.problem)
		}
	}
}
