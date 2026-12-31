// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "testing"

func TestFaithfulOperators(t *testing.T) {
	for _, op := range []string{"~~", "~~*", "?-", "?-|", "?||", "?#"} {
		sql := "SELECT a " + op + " b FROM t"
		wantRefusal(t, sql, dPostgres, dBigQuery, op)
		wantRefusal(t, sql, dPostgres, dMySQL, op)
	}
}
