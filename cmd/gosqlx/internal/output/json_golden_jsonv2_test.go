// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2

package output

// goldenWant returns the golden unchanged: the goldens are recorded on the
// default (v2-backed) encoding/json engine, which writes the U+FFFD that
// replaces invalid UTF-8 as the raw rune.
func goldenWant(want []byte) []byte { return want }
