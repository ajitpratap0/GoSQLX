// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestExtractMySQLCursorAndConditionNames(t *testing.T) {
	for _, dialect := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		t.Run(string(dialect), func(t *testing.T) {
			for _, tc := range []struct{ name, sql, column string }{
				{"cursor", "CREATE PROCEDURE p() BEGIN DECLARE c CURSOR FOR SELECT 1; SELECT c FROM t; END;", "c"},
				{"condition", "CREATE PROCEDURE p() BEGIN DECLARE t CONDITION FOR SQLSTATE '45000'; SELECT t FROM orders; END;", "t"},
				{"local", "CREATE PROCEDURE p() BEGIN DECLARE v INT; DECLARE c CURSOR FOR SELECT 1; SELECT v, c FROM t; END;", "c"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					checkRoutineColumns(t, dialect, tc.sql, []gosqlx.QualifiedName{{Name: tc.column}})
				})
			}
		})
	}
}
