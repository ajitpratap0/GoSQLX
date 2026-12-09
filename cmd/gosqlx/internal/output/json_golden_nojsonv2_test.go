// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !goexperiment.jsonv2

package output

import "bytes"

// goldenWant maps a golden recorded on the default (v2-backed) engine to the
// legacy engine's bytes. The only difference on these inputs: the legacy
// engine writes the U+FFFD that replaces invalid UTF-8 as the escape \ufffd,
// the v2-backed engine as the raw rune. Both decode to the same string.
func goldenWant(want []byte) []byte {
	return bytes.ReplaceAll(want, []byte("\uFFFD"), []byte(`\ufffd`))
}
