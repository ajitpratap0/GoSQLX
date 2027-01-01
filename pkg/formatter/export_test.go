// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

// LineBreaks returns the offsets at which a line of sql may be broken.
func LineBreaks(sql, dialect string) ([]int, error) {
	tokens, err := tokenizeRendered(sql, dialect, 0)
	if err != nil {
		return nil, err
	}
	var at []int
	for _, b := range lineBreaks(sql, tokens) {
		at = append(at, b.at)
	}
	return at, nil
}
