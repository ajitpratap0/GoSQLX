// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

// The classes of the bytes of a bare word, as bits so that the class of a
// word is the union of the classes of its bytes.
const (
	wordUpper uint8 = 1 << iota // A-Z and '_'
	wordLower                   // a-z
	wordDigit                   // 0-9
	wordOther                   // any other byte
)

var wordClasses = func() (t [256]uint8) {
	for i := range t {
		switch c := byte(i); {
		case c == '_' || c >= 'A' && c <= 'Z':
			t[i] = wordUpper
		case c >= 'a' && c <= 'z':
			t[i] = wordLower
		case c >= '0' && c <= '9':
			t[i] = wordDigit
		default:
			t[i] = wordOther
		}
	}
	return t
}()

// wordClass returns the union of the classes of the bytes of v. The scanners
// classify most tokens of a script several times, so this is a table lookup.
func wordClass(v string) uint8 {
	var class uint8
	for i := 0; i < len(v); i++ {
		class |= wordClasses[v[i]]
	}
	return class
}
