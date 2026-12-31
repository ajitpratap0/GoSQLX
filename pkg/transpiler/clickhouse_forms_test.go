// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var chFormTargets = []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dSQLServer, dOracle, dSnowflake, dBigQuery, dRedshift, dGeneric}

func TestClickHouseOutputFormat(t *testing.T) {
	for _, to := range chFormTargets {
		for _, format := range []string{"JSON", "CSV", "TabSeparated"} {
			wantTranspiled(t, "SELECT a FROM t FORMAT "+format, dClickHouse, to, "SELECT a FROM t")
		}
		wantRefusal(t, "SELECT a FROM t FORMAT Null", dClickHouse, to, "ClickHouse FORMAT Null")
	}
	wantRefusal(t, "INSERT INTO t FORMAT CSV", dClickHouse, dPostgres, "SETTINGS")
}
