// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileSQLServerRows runs only these fixed SELECTs against the
// hosted Windows runner's automatic SQL Server LocalDB instance (#1149).
func TestTranspileSQLServerRows(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("requires a GitHub-hosted Windows runner")
	}

	// The two 4s are peers for RANK. Only the outer sort breaks ties.
	const data = " FROM (SELECT 4 AS id, 4 AS v UNION ALL SELECT 2, NULL UNION ALL SELECT 3, -2 UNION ALL SELECT 1, 4) AS t"
	cases := []struct {
		name  string
		from  keywords.SQLDialect
		query string
		want  string
	}{
		{"postgres descending limit", keywords.DialectPostgreSQL,
			"SELECT id, v" + data + " ORDER BY v DESC, id LIMIT 2", "2,NULL\n1,4"},
		{"postgres ascending offset", keywords.DialectPostgreSQL,
			"SELECT id, v" + data + " ORDER BY v, id LIMIT 2 OFFSET 2", "4,4\n2,NULL"},
		{"postgres peer ranks", keywords.DialectPostgreSQL,
			"SELECT id, RANK() OVER (ORDER BY v)" + data + " ORDER BY id", "1,2\n2,4\n3,1\n4,2"},
		{"mysql comma limit", keywords.DialectMySQL,
			"SELECT id, v" + data + " ORDER BY v, id LIMIT 1, 2", "3,-2\n1,4"},
		{"sqlite ifnull", keywords.DialectSQLite,
			"SELECT id, IFNULL(v, 99)" + data + " ORDER BY id", "1,4\n2,99\n3,-2\n4,4"},
	}

	// SQL goes to SqlClient via stdin, never into PowerShell source.
	// Each result has two integer columns with a nullable second value.
	const script = `
$ErrorActionPreference = 'Stop'
$db = [System.Data.SqlClient.SqlConnection]::new('Server=(localdb)\MSSQLLocalDB;Integrated Security=true;Pooling=false;Connect Timeout=15')
try {
    # A fresh runner can time out while the automatic instance is created.
    try { $db.Open() }
    catch [System.Data.SqlClient.SqlException] {
        Start-Sleep -Seconds 2
        $db.Open()
    }
    [Console]::WriteLine($db.ServerVersion)
    $cmd = $db.CreateCommand()
    $cmd.CommandTimeout = 10
    $cmd.CommandText = [Console]::In.ReadToEnd()
    $rows = $cmd.ExecuteReader()
    if ($rows.FieldCount -ne 2) { throw 'Expected two columns' }
    while ($rows.Read()) {
        $v = if ($rows.IsDBNull(1)) { 'NULL' } else { $rows.GetValue(1) }
        [Console]::WriteLine(('{0},{1}' -f $rows.GetValue(0), $v))
    }
    if ($rows.NextResult()) { throw 'Unexpected extra result set' }
} finally {
    $db.Dispose()
}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sql, err := gosqlx.Transpile(tc.query, tc.from, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("transpile %q: %v", tc.query, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Stdin = strings.NewReader(sql)
			cmd.WaitDelay = 2 * time.Second
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("SQL Server LocalDB failed for %q: %v\n%s", sql, err, output)
			}
			lines := strings.ReplaceAll(string(output), "\r\n", "\n")
			version, got, ok := strings.Cut(lines, "\n")
			if !ok || version == "" {
				t.Fatalf("missing SQL Server version in %q", lines)
			}
			t.Logf("SQL Server LocalDB %s", version)
			if strings.TrimSuffix(got, "\n") != tc.want {
				t.Fatalf("%q: got %q, want %q", sql, got, tc.want)
			}
		})
	}
}
