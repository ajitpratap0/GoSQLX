// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build gosqlx_spellcheck

package spellgate

import "fmt"

// shadowCheck reports whether Finish restores certified output to check it
// (the gosqlx_spellcheck build tag).
const shadowCheck = true

// checkShadow panics when restoring the certified output out gives restored
// rather than out: the parse certified a statement whose output
// RestoreSourceCase would still change.
func checkShadow(out, restored string) {
	if out == restored {
		return
	}
	i := 0
	for i < len(out) && i < len(restored) && out[i] == restored[i] {
		i++
	}
	lo := max(i-40, 0)
	panic(fmt.Sprintf("spellgate: certified output changed by RestoreSourceCase at byte %d: %q -> %q",
		i, out[lo:min(i+40, len(out))], restored[lo:min(i+40, len(restored))]))
}
