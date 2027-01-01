// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"
)

func TestClickHouseWildcardOrderTranslation(t *testing.T) {
	for _, sql := range []string{
		"SELECT * REPLACE (b AS a) EXCEPT (a) FROM t3",
		"SELECT * REPLACE (b AS a) REPLACE (a AS a) FROM t3",
	} {
		if out, err := Transpile(sql, dClickHouse, dBigQuery); err == nil || !strings.Contains(err.Error(), "order of ClickHouse wildcard modifiers") {
			t.Errorf("%s: got %q, %v, want wildcard order error", sql, out, err)
		}
	}
	if out, err := Transpile("SELECT * EXCEPT (c) FROM t3", dClickHouse, dBigQuery); err != nil || out != "SELECT * EXCEPT (c) FROM t3" {
		t.Errorf("plain EXCEPT: got %q, %v", out, err)
	}
	const sql = "SELECT * REPLACE (b AS a) EXCEPT (c) FROM t3"
	if out, err := Transpile(sql, dClickHouse, dBigQuery); err != nil || out != "SELECT * EXCEPT (c) REPLACE (b AS a) FROM t3" {
		t.Errorf("%s: got %q, %v", sql, out, err)
	}
}
