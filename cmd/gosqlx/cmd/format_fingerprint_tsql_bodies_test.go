// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import "testing"

// TestFormat_FingerprintPreservingTSQLBodies checks that formatting keeps
// the statement separators of T-SQL bodies whose statements the source did
// not end with ";": a table-first trigger body and BEGIN ... END, TRY/CATCH
// blocks, nested ones included.
func TestFormat_FingerprintPreservingTSQLBodies(t *testing.T) {
	for _, sql := range []string{
		"CREATE TRIGGER trg ON t AFTER INSERT AS UPDATE t SET a = 1 DELETE FROM u",
		"CREATE TRIGGER trg ON t AFTER INSERT AS UPDATE t SET a = 1; DELETE FROM u",
		"CREATE TRIGGER trg ON t AFTER INSERT AS BEGIN UPDATE t SET a = 1 DELETE FROM u END",
		"BEGIN TRY UPDATE t SET a = 1 DELETE FROM u END TRY BEGIN CATCH SELECT 1 THROW END CATCH",
		"BEGIN UPDATE t SET a = 1 BEGIN SELECT 1 END SELECT 2 END",
	} {
		for _, m := range fingerprintFormatModes() {
			if kind, out := checkFingerprintPreserved(sql, "sqlserver", m); kind != "" {
				t.Errorf("%s: %s for %q:\n%s", m.name, kind, sql, out)
			}
		}
	}
}
