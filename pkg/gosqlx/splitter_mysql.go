// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

// mysqlHeader tracks just the words at parenthesis depth zero. The main
// splitter already skips quoted names, strings and comments. Only the first
// statement of the definition can open a compound body without BEGIN.
type mysqlHeader uint8

const (
	mysqlNone mysqlHeader = iota
	mysqlCreate
	mysqlDefiner
	mysqlParams
	mysqlOptions
	mysqlTrigger
	mysqlRow
	mysqlOrder
	mysqlEvent
	mysqlBody
	mysqlCompound
)

// mysqlWord mirrors routineBodyStart and routineBodyAt in the parser.
// It is called only for MySQL/MariaDB with the default delimiter.
func (s *procState) mysqlWord(src string, i, j int) {
	w := src[i:j]
	switch s.mysql {
	case mysqlNone:
		if s.stmtStart {
			switch {
			case equalFoldASCII(w, "create"):
				s.mysql = mysqlCreate
			case equalFoldASCII(w, "alter") && nextWordIs(src, j, true, "event"):
				s.mysql = mysqlCreate
			}
		}
	case mysqlCreate, mysqlDefiner:
		switch {
		case equalFoldASCII(w, "or"), equalFoldASCII(w, "replace"):
		case equalFoldASCII(w, "definer"):
			s.mysql = mysqlDefiner
		case equalFoldASCII(w, "procedure"), equalFoldASCII(w, "function"):
			s.mysql = mysqlParams
		case equalFoldASCII(w, "trigger"):
			s.mysql = mysqlTrigger
		case equalFoldASCII(w, "event"):
			s.mysql = mysqlEvent
		default:
			if s.mysql != mysqlDefiner {
				s.mysql = mysqlNone
			}
		}
	case mysqlTrigger:
		if equalFoldASCII(w, "for") && nextWordIs(src, j, true, "each") {
			s.mysql = mysqlRow
		}
	case mysqlRow:
		if equalFoldASCII(w, "row") {
			s.mysql = mysqlBody
		}
	case mysqlOrder:
		s.mysql = mysqlBody
	case mysqlEvent:
		if equalFoldASCII(w, "do") {
			s.mysql = mysqlBody
		}
	case mysqlOptions, mysqlBody:
		if s.mysql == mysqlBody && (equalFoldASCII(w, "follows") || equalFoldASCII(w, "precedes")) {
			// splitCore skips a backtick-quoted trigger name.
			if _, c, _ := peekWordWithHash(src, j, true); c != '`' {
				s.mysql = mysqlOrder
			}
			return
		}
		switch procKind(w) {
		case kwIf, kwCase, kwLoop, kwRepeat, kwWhile:
		case kwFor:
			if !s.topDeclare { // MariaDB only
				s.mysql = mysqlNone
				return
			}
		default:
			// A label may precede a loop. The first simple statement
			// ends the header before any CASE expression or IF() call.
			if _, c, _ := peekWordWithHash(src, j, true); c == ':' {
				return
			}
			if s.mysql == mysqlOptions {
				var buf [12]byte
				switch string(foldWord(&buf, w)) {
				case "set":
					if equalFoldASCII(prevWord(src, i), "character") || equalFoldASCII(prevWord(src, i), "returns") {
						return
					}
				case "begin", "return", "as", "is", "select", "insert", "delete", "update", "replace", "call", "do",
					"with", "values", "table", "drop", "create", "alter", "signal", "resignal", "execute":
				default:
					return // return type or routine characteristic
				}
			}
			s.mysql = mysqlNone
			return
		}
		s.mysql, s.stmtStart = mysqlCompound, true
	}
}

func mysqlRoutineFollows(src string, j int) bool {
	w, _, j := peekWordWithHash(src, j, true)
	if equalFoldASCII(w, "or") && nextWordIs(src, j, true, "replace") {
		_, _, j = peekWordWithHash(src, j, true)
		w, _, _ = peekWordWithHash(src, j, true)
	}
	return equalFoldASCII(w, "procedure") || equalFoldASCII(w, "function") ||
		equalFoldASCII(w, "trigger") || equalFoldASCII(w, "event")
}
