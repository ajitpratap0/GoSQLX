// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

func isPostgresOptionNumber(s string) bool {
	if strings.Contains(s, "_") {
		s = strings.ReplaceAll(s, "_", "")
	}
	if isPragmaNumber(s) {
		return true
	}
	if s != "" && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if len(s) < 3 || s[0] != '0' {
		return false
	}
	var limit byte
	switch s[1] | 0x20 {
	case 'b':
		limit = '2'
	case 'o':
		limit = '8'
	default:
		return false
	}
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] >= limit {
			return false
		}
	}
	return true
}
