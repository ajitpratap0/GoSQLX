// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import "testing"

func TestTranspileEmptySchemaFile(t *testing.T) {
	schema := writeTemp(t, "empty.sql", "")
	sql := "SELECT a / b FROM nums"
	res := runCLI(t, &sql, "transpile", "--schema", schema, "--from", "postgresql", "--to", "mysql", "-")
	const want = "transpile: schema: found no CREATE TABLE or CREATE VIEW statement, so it gives no column types"
	if res.stdout != "" || res.err == nil || res.err.Error() != want {
		t.Fatalf("transpile with empty schema = %q, %v, want empty output and %q", res.stdout, res.err, want)
	}
}
