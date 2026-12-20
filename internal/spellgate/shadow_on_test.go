// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build gosqlx_spellcheck

package spellgate

import (
	"strings"
	"testing"
)

// TestShadowCheckNamesTheChange checks that the gosqlx_spellcheck panic
// says where the certified output and its restore differ.
func TestShadowCheckNamesTheChange(t *testing.T) {
	defer func() {
		r := recover()
		msg, ok := r.(string)
		if !ok || !strings.Contains(msg, "at byte 7") || !strings.Contains(msg, `"SELECT extract`) {
			t.Fatalf("panic = %v", r)
		}
	}()
	Finish("SELECT EXTRACT(DAY FROM d)", true, func(string) string { return "SELECT extract(DAY FROM d)" })
}
