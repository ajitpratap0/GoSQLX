// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !gosqlx_spellcheck

package spellgate

// shadowCheck reports whether Finish restores certified output to check it
// (the gosqlx_spellcheck build tag).
const shadowCheck = false

// checkShadow is a no-op without the gosqlx_spellcheck build tag.
func checkShadow(_, _ string) {}
