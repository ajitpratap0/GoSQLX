// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestPrivateCounts(t *testing.T) {
	for _, fold := range []bool{false, true} {
		m, err := New("pg", fold)
		if err != nil {
			t.Fatal(err)
		}
		const q = "SELECT card FROM private_table WHERE name = 'Ajit'"
		if err = m.Add(q, 4); err != nil {
			t.Fatal(err)
		}
		if err = m.Add("SELECT card FROM private_table WHERE name = 'Other'", 3); err != nil {
			t.Fatal(err)
		}
		if err = m.Add("SELECT 1", 2); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"card", "private_table", "Ajit", "Other", "SELECT"} {
			if strings.Contains(string(raw), s) {
				t.Fatalf("manifest disclosed %s", s)
			}
		}
		ranked, err := m.Rank(map[string]string{"a": q, "b": "SELECT foo", "c": "SELECT 2"})
		if err != nil {
			t.Fatal(err)
		}
		if ranked[0].ID != "a" || ranked[0].Count != 7 || ranked[1].Count != 2 || ranked[2].State != "unmatched" {
			t.Fatalf("%+v", ranked)
		}
		r, err := m.Rank(map[string]string{"a": q, "b": q})
		if err != nil || len(r) != 2 || r[0].Count != 0 || r[1].State != "ambiguous" {
			t.Fatalf("%+v %v", r, err)
		}
		if err = m.Add(q, math.MaxUint64); err == nil {
			t.Fatal("wrapped count")
		}
		if err = m.Add("SELECT 'unterminated", 1); err == nil || strings.Contains(err.Error(), "unterminated") {
			t.Fatal("expected redacted error")
		}
		m.Counts["raw"] = 1
		if err = m.Validate(); err == nil {
			t.Fatal("bad key")
		}
	}
}
