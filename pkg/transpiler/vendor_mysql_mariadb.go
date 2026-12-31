// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

type mysqlVendorWords uint32

const (
	mysqlVendorAlter mysqlVendorWords = 1 << iota
	mysqlVendorCreate
	mysqlVendorDrop
	mysqlVendorAlgorithm
	mysqlVendorVisibility
	mysqlVendorTable
	mysqlVendorValues
	mysqlVendorRow
	mysqlVendorColumnFormat
	mysqlVendorReplace
	mysqlVendorInsert
	mysqlVendorDelete
	mysqlVendorUpdate
	mysqlVendorValue
	mysqlVendorCharset
	mysqlVendorChar
	mysqlVendorUsing
	mysqlVendorHint
	mysqlVendorIndex
	mysqlVendorDistinct
	mysqlVendorAll
	mysqlVendorCount
	mysqlVendorOutfile
	mysqlVendorTail
	mysqlVendorQueryParen
)

const mysqlVendorExclusive = mysqlVendorColumnFormat | mysqlVendorTable

func (w mysqlVendorWords) hasAll(bits mysqlVendorWords) bool { return w&bits == bits }

// mysqlMariaDBSyntaxNeeded screens for the words of mysqlMariaDBSyntax.
// It deliberately scans comments and delimited names as well, so an unusual
// token boundary can only trigger an extra tree walk.
func mysqlMariaDBSyntaxNeeded(sql string, to keywords.SQLDialect) bool {
	familyTarget := mysqlFamily(to)
	var seen mysqlVendorWords
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		flags := vendorBytes[c]
		if flags&vendorAnyByte != 0 {
			return true
		}
		if !familyTarget {
			switch c {
			case '"':
				return true
			case '(':
				if seen&mysqlVendorQueryParen == 0 && mysqlVendorSubqueryStart(sql[i+1:]) {
					seen |= mysqlVendorQueryParen
				}
			}
		}
		if flags&vendorFirstMySQL == 0 || i > 0 && vendorBytes[sql[i-1]]&vendorWordByte != 0 {
			continue
		}
		end := i + 1
		for end < len(sql) && vendorBytes[sql[end]]&vendorWordByte != 0 {
			end++
		}
		if !familyTarget && end == i+1 && c|0x20 == 'n' && end < len(sql) && sql[end] == '\'' {
			return true
		}
		hit := mysqlVendorWord(sql[i:end])
		if hit&mysqlVendorExclusive != 0 {
			return true
		}
		if !familyTarget && hit&(mysqlVendorCreate|mysqlVendorDrop|mysqlVendorAlter|mysqlVendorCharset|mysqlVendorOutfile) != 0 {
			return true
		}
		if hit != mysqlVendorReplace || !mysqlVendorStartsParen(sql[end:]) {
			seen |= hit
		}
		i = end - 1
	}
	if familyTarget {
		return seen.hasAll(mysqlVendorDrop|mysqlVendorAlgorithm) ||
			seen.hasAll(mysqlVendorAlter|mysqlVendorVisibility) ||
			seen.hasAll(mysqlVendorValues|mysqlVendorRow)
	}
	return seen.hasAll(mysqlVendorValues|mysqlVendorRow) || seen.hasAll(mysqlVendorChar|mysqlVendorUsing) ||
		seen.hasAll(mysqlVendorDistinct|mysqlVendorAll) ||
		seen.hasAll(mysqlVendorDistinct|mysqlVendorCount) && strings.IndexByte(sql, ',') >= 0 ||
		seen.hasAll(mysqlVendorQueryParen|mysqlVendorTail) || seen&mysqlVendorReplace != 0 ||
		seen.hasAll(mysqlVendorInsert|mysqlVendorValue) ||
		seen&mysqlVendorInsert != 0 && (strings.IndexByte(sql, '.') >= 0 || strings.Contains(sql, ":=")) ||
		seen&mysqlVendorDelete != 0 && strings.IndexByte(sql, '.') >= 0 && strings.IndexByte(sql, '*') >= 0 ||
		seen.hasAll(mysqlVendorUpdate|mysqlVendorHint|mysqlVendorIndex)
}

func mysqlVendorStartsParen(sql string) bool {
	sql = strings.TrimLeft(sql, " \t\r\n\v\f")
	return sql != "" && sql[0] == '('
}

func mysqlVendorSubqueryStart(sql string) bool {
	sql = strings.TrimLeft(sql, " \t\n\r\v\f")
	if sql == "" {
		return false
	}
	// Comments may separate a parenthesis from the first query token.
	switch sql[0] {
	case '(', '#', '/', '-':
		return true
	case 's', 'S':
		return len(sql) >= 6 && strings.EqualFold(sql[:6], "select")
	case 'v', 'V':
		return len(sql) >= 6 && strings.EqualFold(sql[:6], "values")
	case 't', 'T':
		return len(sql) >= 5 && strings.EqualFold(sql[:5], "table")
	case 'w', 'W':
		return len(sql) >= 4 && strings.EqualFold(sql[:4], "with")
	}
	return false
}

func mysqlVendorWord(word string) mysqlVendorWords {
	// First letters are marked in vendorBytes. Compare the candidate's length
	// before folding its case.
	switch len(word) {
	case 3:
		switch {
		case strings.EqualFold(word, "all"):
			return mysqlVendorAll
		case strings.EqualFold(word, "row"):
			return mysqlVendorRow
		case strings.EqualFold(word, "key"):
			return mysqlVendorIndex
		case strings.EqualFold(word, "use"):
			return mysqlVendorHint
		}
	case 4:
		switch {
		case strings.EqualFold(word, "char"):
			return mysqlVendorChar
		case strings.EqualFold(word, "drop"):
			return mysqlVendorDrop
		case strings.EqualFold(word, "lock"):
			return mysqlVendorAlgorithm
		}
	case 5:
		switch {
		case strings.EqualFold(word, "alter"):
			return mysqlVendorAlter
		case strings.EqualFold(word, "order"), strings.EqualFold(word, "limit"), strings.EqualFold(word, "fetch"):
			return mysqlVendorTail
		case strings.EqualFold(word, "index"):
			return mysqlVendorIndex
		case strings.EqualFold(word, "table"), strings.EqualFold(word, "rtree"):
			return mysqlVendorTable
		case strings.EqualFold(word, "value"):
			return mysqlVendorValue
		case strings.EqualFold(word, "using"):
			return mysqlVendorUsing
		case strings.EqualFold(word, "count"):
			return mysqlVendorCount
		case strings.EqualFold(word, "force"):
			return mysqlVendorHint
		}
	case 6:
		switch {
		case strings.EqualFold(word, "create"):
			return mysqlVendorCreate
		case strings.EqualFold(word, "values"):
			return mysqlVendorValues
		case strings.EqualFold(word, "insert"):
			return mysqlVendorInsert
		case strings.EqualFold(word, "delete"):
			return mysqlVendorDelete
		case strings.EqualFold(word, "update"):
			return mysqlVendorUpdate
		case strings.EqualFold(word, "offset"):
			return mysqlVendorTail
		case strings.EqualFold(word, "ignore"):
			return mysqlVendorHint
		}
	case 7:
		switch {
		case strings.EqualFold(word, "replace"):
			return mysqlVendorReplace
		case strings.EqualFold(word, "charset"):
			return mysqlVendorCharset
		case strings.EqualFold(word, "visible"):
			return mysqlVendorVisibility
		case strings.EqualFold(word, "outfile"):
			return mysqlVendorOutfile
		}
	case 8:
		switch {
		case strings.EqualFold(word, "distinct"):
			return mysqlVendorDistinct
		case strings.EqualFold(word, "dumpfile"):
			return mysqlVendorOutfile
		}
	case 9:
		switch {
		case strings.EqualFold(word, "algorithm"):
			return mysqlVendorAlgorithm
		case strings.EqualFold(word, "invisible"):
			return mysqlVendorVisibility
		case strings.EqualFold(word, "character"):
			return mysqlVendorCharset
		}
	case 13:
		if strings.EqualFold(word, "column_format") {
			return mysqlVendorColumnFormat
		}
	case 16, 26:
		if strings.EqualFold(word, "engine_attribute") || strings.EqualFold(word, "secondary_engine_attribute") {
			return mysqlVendorColumnFormat
		}
	}
	return 0
}
