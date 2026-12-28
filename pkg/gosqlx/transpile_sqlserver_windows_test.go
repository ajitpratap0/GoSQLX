// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileSQLServerRows runs only these fixed SELECTs against the
// hosted Windows runner's SQL Server LocalDB runtime (#1149).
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

	// One startup and one deadline for the whole fixture. Opening the
	// automatic instance on each connection repeated startup failures
	// across every case, taking over three minutes on a cold runner.
	ctx, cancel := context.WithTimeout(t.Context(), 85*time.Second)
	defer cancel()
	instance := startSQLServerLocalDB(t, ctx)

	// SQL goes to SqlClient via stdin, never into PowerShell source.
	// Each result has two integer columns with a nullable second value.
	const script = `
$ErrorActionPreference = 'Stop'
$db = [System.Data.SqlClient.SqlConnection]::new('Server=(localdb)\' + $env:GOSQLX_LOCALDB + ';Integrated Security=true;Pooling=false;Connect Timeout=10')
$phase = 'connect'
try {
    $db.Open()
    [Console]::WriteLine($db.ServerVersion)
    $phase = 'query'
    $cmd = $db.CreateCommand()
    $cmd.CommandTimeout = 10
    $cmd.CommandText = [Console]::In.ReadToEnd()
    $rows = $cmd.ExecuteReader()
    if ($rows.FieldCount -ne 2) { [Console]::WriteLine('Expected two columns'); exit 1 }
    while ($rows.Read()) {
        $v = if ($rows.IsDBNull(1)) { 'NULL' } else { $rows.GetValue(1) }
        [Console]::WriteLine(('{0},{1}' -f $rows.GetValue(0), $v))
    }
    if ($rows.NextResult()) { [Console]::WriteLine('Unexpected extra result set'); exit 1 }
} catch [System.Data.SqlClient.SqlException] {
    $e = $_.Exception
    [Console]::WriteLine(('{0} failed: SQL {1}, class {2}, state {3}' -f $phase, $e.Number, $e.Class, $e.State))
    exit 1
} finally {
    $db.Dispose()
}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sql, err := gosqlx.Transpile(tc.query, tc.from, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("transpile %q: %v", tc.query, err)
			}
			cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Env = append(cmd.Environ(), "GOSQLX_LOCALDB="+instance)
			cmd.Stdin = strings.NewReader(sql)
			cmd.WaitDelay = 2 * time.Second
			// Only the controlled stdout protocol belongs in CI logs. Native
			// error output can contain the runner's paths and account name.
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("SQL Server LocalDB failed for %q: %s\n%s", sql, localDBFailure(ctx, cmd), output)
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

// Give SqlLocalDB its own startup budget before SqlClient's login timeout
// starts. Never configure, stop or delete the runner's automatic instance.
func startSQLServerLocalDB(t *testing.T, ctx context.Context) string {
	t.Helper()
	tool, err := exec.LookPath("SqlLocalDB.exe")
	if err != nil {
		// The Visual Studio component can install the utility off PATH.
		root := os.Getenv("ProgramFiles")
		matches, err := filepath.Glob(filepath.Join(root, "Microsoft SQL Server", "[0-9][0-9][0-9]", "Tools", "Binn", "SqlLocalDB.exe"))
		if !filepath.IsAbs(root) || err != nil || len(matches) == 0 {
			t.Fatal("SqlLocalDB.exe unavailable on the hosted Windows runner")
		}
		tool = matches[len(matches)-1]
	}

	name := "GoSQLX_" + rand.Text()
	t.Cleanup(func() {
		// Creation can leave a partial instance. Try both operations even
		// if startup timed out or the instance has already stopped.
		for _, op := range []string{"stop", "delete"} {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			cmd := exec.CommandContext(cleanup, tool, op, name)
			if err := cmd.Run(); err != nil {
				t.Errorf("SqlLocalDB %s: %s", op, localDBFailure(cleanup, cmd))
			}
			cancel()
		}
	})

	start, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for _, op := range []string{"create", "start"} {
		cmd := exec.CommandContext(start, tool, op, name)
		if err := cmd.Run(); err != nil {
			// A startup failure may precede any SqlClient error. Only log
			// numeric diagnostics from this instance's own UTF-16 error log.
			logPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Microsoft SQL Server Local DB", "Instances", name, "error.log")
			if log, err := os.ReadFile(logPath); err == nil {
				codes := regexp.MustCompile("Error: [0-9]+, Severity: [0-9]+, State: [0-9]+")
				for _, code := range codes.FindAllString(strings.ReplaceAll(string(log), "\x00", ""), 5) {
					t.Logf("SQL Server startup: %s", code)
				}
			}
			t.Fatalf("SqlLocalDB %s: %s", op, localDBFailure(start, cmd))
		}
	}
	return name
}

func localDBFailure(ctx context.Context, cmd *exec.Cmd) string {
	if err := ctx.Err(); err != nil {
		return err.Error()
	}
	if cmd.ProcessState == nil {
		return "could not launch process"
	}
	return fmt.Sprintf("exit code %d", cmd.ProcessState.ExitCode())
}
