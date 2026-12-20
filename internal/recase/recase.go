// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package recase rewrites the letter case of the words of SQL text, for the
// source-case oracle, fuzz test and benchmarks of the format entry points
// (pkg/formatter and pkg/gosqlx). Only words are changed: string literals, quoted
// names, comments and dollar-quoted bodies are left as written, so a
// rewritten statement means what the original did wherever the dialect
// folds the case of unquoted words.
package recase

import "strings"

// Fold returns the letter c of a word in its new case; i is the index of c
// in the word and k the occurrence of the word (counted ignoring case,
// from 0) in the text.
type Fold func(i, k int, c byte) byte

// Variant is a named case rewrite.
type Variant struct {
	Name string
	Fold Fold // nil: the text as written
}

// Variants are the case variants the source-case oracle checks: as written,
// every word in lower case, in upper case, in alternating case, and with the
// k-th occurrence of each word in lower case, upper case or capitalised as
// k mod 3 is 0, 1 or 2 (so one name is spelled several ways, which exercises
// the positional pairing of RestoreSourceCase).
var Variants = []Variant{
	{Name: "written"},
	{Name: "lower", Fold: func(_, _ int, c byte) byte { return Lower(c) }},
	{Name: "upper", Fold: func(_, _ int, c byte) byte { return Upper(c) }},
	{Name: "alternating", Fold: func(i, _ int, c byte) byte {
		if i%2 == 0 {
			return Upper(c)
		}
		return Lower(c)
	}},
	{Name: "occurrence", Fold: OccurrenceFold},
}

// OccurrenceFold is the "occurrence" variant: occurrence k of a word in
// lower case, upper case or capitalised as k mod 3 is 0, 1 or 2.
func OccurrenceFold(i, k int, c byte) byte {
	switch k % 3 {
	case 0:
		return Lower(c)
	case 1:
		return Upper(c)
	}
	if i == 0 {
		return Upper(c)
	}
	return Lower(c)
}

// MaskFold returns the fold that writes word n of the text (counting every
// word, from 0) in upper case when bit n%64 of mask is set and in lower case
// otherwise.
func MaskFold(mask uint64) func(n, i int, c byte) byte {
	return func(n, _ int, c byte) byte {
		if mask>>(uint(n)%64)&1 != 0 {
			return Upper(c)
		}
		return Lower(c)
	}
}

// Lower returns the ASCII lower-case form of c.
func Lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Upper returns the ASCII upper-case form of c.
func Upper(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

// WordByte reports whether c can be part of a word: ASCII letters, digits,
// '_', '$', '@', '#' and any byte of a multi-byte UTF-8 character.
func WordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '_' || c == '$' || c == '@' || c == '#' || c >= 0x80
}

// Words applies fold to every ASCII letter of the words of sql outside
// string literals, quoted names, comments and dollar-quoted bodies. dialect
// is the keywords.SQLDialect string the SQL is tokenized in ("" for the
// tokenizer's default, PostgreSQL): it decides how '[' is read (see
// bracketsOf).
func Words(sql, dialect string, fold Fold) string {
	if fold == nil {
		return sql
	}
	seen := map[string]int{}
	return rewrite(sql, bracketsOf(dialect), func(_ int, word []byte) {
		key := strings.ToUpper(string(word))
		k := seen[key]
		seen[key] = k + 1
		for i, c := range word {
			word[i] = fold(i, k, c)
		}
	})
}

// Numbered applies fold to every ASCII letter of the words of sql, as
// Words does; n is the index of the word in sql (from 0).
func Numbered(sql, dialect string, fold func(n, i int, c byte) byte) string {
	return rewrite(sql, bracketsOf(dialect), func(n int, word []byte) {
		for i, c := range word {
			word[i] = fold(n, i, c)
		}
	})
}

// brackets says how '[' is read: as punctuation, so the subscript or array
// constructor it opens is recased like any other text (bracketsNone); as the
// start of a quoted name ending at the first ']' (bracketsName); or as the
// start of a quoted name ending at the first ']' not doubled, "]]" being an
// escaped ']' (bracketsEscaped).
type brackets uint8

const (
	bracketsNone brackets = iota
	bracketsName
	bracketsEscaped
)

// bracketsOf returns how the tokenizer (pkg/sql/tokenizer) reads '[' in
// dialect: as a quoted name in SQL Server, with "]]" escaping ']', and in
// SQLite, ending at the first ']'; as a bracket token in every other
// dialect, including the default ("").
func bracketsOf(dialect string) brackets {
	switch dialect {
	case "sqlserver":
		return bracketsEscaped
	case "sqlite":
		return bracketsName
	}
	return bracketsNone
}

// rewrite calls edit with each word of sql (outside literals, quoted
// names, comments and dollar-quoted bodies) and its index, letting it
// change the word's bytes in place, and returns the result.
func rewrite(sql string, br brackets, edit func(n int, word []byte)) string {
	b := []byte(sql)
	n := 0
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == '\'' || c == '"' || c == '`' || c == '[' && br != bracketsNone:
			end := c
			if c == '[' {
				end = ']'
			}
			i++
			for i < len(b) {
				if b[i] == end {
					// "]]" stays inside a SQL Server name.
					if c == '[' && br == bracketsEscaped && i+1 < len(b) && b[i+1] == ']' {
						i += 2
						continue
					}
					break
				}
				if b[i] == '\\' && c == '\'' {
					i++
				}
				i++
			}
			i++
		case c == '-' && i+1 < len(b) && b[i+1] == '-':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 {
				return string(b)
			}
			i += j + 4
		case c == '$':
			// Dollar-quoted bodies and parameters are left alone.
			j := i + 1
			for j < len(b) && WordByte(b[j]) && b[j] != '$' {
				j++
			}
			if j < len(b) && b[j] == '$' {
				tag := sql[i : j+1]
				k := strings.Index(sql[j+1:], tag)
				if k < 0 {
					return string(b)
				}
				i = j + 1 + k + len(tag)
				continue
			}
			i = j
		case WordByte(c):
			j := i
			for j < len(b) && WordByte(b[j]) {
				j++
			}
			edit(n, b[i:j])
			n++
			i = j
		default:
			i++
		}
	}
	return string(b)
}
