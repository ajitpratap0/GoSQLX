// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gosqlx

import (
	"strings"

	sqldialect "github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// SplitStatements splits a SQL source string into top-level statements on
// unquoted semicolons. It is dialect-aware: depending on the supplied dialect
// it understands features that the conservative ANSI-compatible path cannot,
// notably PostgreSQL dollar-quoting, MySQL/ClickHouse backtick identifiers,
// SQL Server bracketed identifiers, PostgreSQL E-string backslash escapes,
// and PostgreSQL nested block comments.
//
// Recognised dialect strings (case-insensitive) — unknown values fall back to
// the conservative ANSI profile:
//
//	"postgresql", "postgres", "pg" — dollar-quotes, E-strings, nested /*…*/
//	"mysql", "mariadb"            — backtick identifiers
//	"snowflake", "redshift"       — $$ … $$ procedure bodies
//	"clickhouse"                  — backtick identifiers
//	"sqlserver", "mssql", "tsql"  — [bracketed identifiers], GO batch separator
//	"oracle"                      — DECLARE / IS|AS sections, "/" line terminator
//	""                            — ANSI only (single/double quotes, line/block comments)
//
// Compound statements stay in one piece in every dialect (see the notes on
// procedural scripts below): a BEGIN … END body is not cut at its inner ';'.
//
// The returned slice preserves the original byte ranges between semicolons
// (the terminating ';' itself is stripped). Client directive lines (GO,
// DELIMITER, a lone "/") are consumed and appear in no segment. Empty or whitespace-only segments
// are NOT filtered out here; callers such as ParseReaderMultiple trim and
// skip them. This mirrors the long-standing behaviour of the splitter that
// this function replaces.
//
// The returned segments are substrings of sql: no bytes are copied, so
// retaining any one segment keeps the whole input string reachable. Callers
// that keep a single small statement from a very large script and want the
// script to be garbage collected should strings.Clone that segment.
//
// The splitter is intentionally a hand-written state machine rather than a
// full tokenizer: it only needs to know what it is inside of, not what the
// tokens mean. That keeps it fast, robust against partial or syntactically
// invalid SQL (the parser still gets a chance to report those problems
// downstream), and its only allocation is the result slice.
func SplitStatements(sql, dialect string) []string {
	p := profileForDialect(dialect)
	if d := sqldialect.Parse(dialect); d != sqldialect.Unknown {
		p.supportsBackslash = d.StringEscape() != sqldialect.StringEscapeNone
	}
	return splitWithProfile(sql, p)
}

// ScriptPart is one piece of a script returned by SplitScript: either a
// statement or a client directive line.
type ScriptPart struct {
	// Text is the statement text without its terminator, or the verbatim
	// directive line (including its line break) when Directive is true.
	Text string
	// Directive reports that Text is a client directive (GO, DELIMITER, a
	// lone "/") rather than a statement.
	Directive bool
	// Terminator is the statement terminator in force for a statement:
	// ";" unless a DELIMITER directive changed it. Empty for directives.
	Terminator string
}

// SplitScript is like SplitStatements but keeps the client directive lines
// (GO, DELIMITER, a lone "/") as ScriptPart values in script order instead of
// discarding them, so a tool can rewrite the statements and leave the
// directives where they were. Blank statement segments are dropped.
// Statement parts are the same substrings SplitStatements returns.
func SplitScript(sql, dialect string) []ScriptPart {
	p := profileForDialect(dialect)
	if d := sqldialect.Parse(dialect); d != sqldialect.Unknown {
		p.supportsBackslash = d.StringEscape() != sqldialect.StringEscapeNone
	}
	var dirs []scriptDirective
	segs, open := splitCore(sql, p, &dirs)
	if open && p.beginSemi {
		p.beginSemi = false
		dirs = dirs[:0]
		segs, open = splitCore(sql, p, &dirs)
	}
	if open {
		p.noBlocks = true
		p.noParens = true
		dirs = dirs[:0]
		segs, _ = splitCore(sql, p, &dirs)
	}
	parts := make([]ScriptPart, 0, len(segs)+len(dirs))
	term := ";"
	di := 0
	emitDirs := func(n int) {
		for di < len(dirs) && dirs[di].before <= n {
			parts = append(parts, ScriptPart{Text: dirs[di].text, Directive: true})
			term = ";"
			if dirs[di].delim != "" {
				term = dirs[di].delim
			}
			di++
		}
	}
	for n, seg := range segs {
		emitDirs(n)
		if strings.TrimSpace(seg) == "" {
			continue
		}
		parts = append(parts, ScriptPart{Text: seg, Terminator: term})
	}
	emitDirs(len(segs))
	return parts
}

// Procedural scripts. Beyond plain ';' separation the splitter keeps compound
// statements whole: BEGIN … END blocks (triggers, procedures, T-SQL batches),
// CASE … END, IF … END IF and loops inside a block, Oracle DECLARE / IS|AS
// sections, and PostgreSQL BEGIN ATOMIC bodies. It also honours the batch
// separators of client tools: a line holding only GO [n] for SQL Server, a
// DELIMITER directive for MySQL/MariaDB, and a line holding only "/" for
// Oracle. Directive lines are consumed and do not appear in any segment.
// Transaction statements (BEGIN; BEGIN TRANSACTION; …) are not blocks, and a
// script whose blocks or parentheses do not balance falls back in one extra
// linear pass to plain semicolon splitting, so the parser can reject malformed
// fragments without hiding subsequent statements.

// dialectProfile collects the per-dialect feature flags the splitter needs.
// Profiles are immutable and shared; one is resolved per call and passed to
// the state machine by value-ish (read-only) pointer.
type dialectProfile struct {
	supportsDollarQuoting bool
	bareDollarOnly        bool // only $$ ... $$ (no $tag$); $ may appear inside identifiers
	supportsBackticks     bool
	supportsBrackets      bool
	supportsEStrings      bool
	supportsBackslash     bool
	// backslashDouble: a backslash escapes the next byte inside "..." too
	// (BigQuery, whose double-quoted text is a string literal).
	backslashDouble             bool
	supportsNestedBlockComments bool
	hashComments                bool
	// dashNeedsSpace is MySQL and MariaDB: "--" starts a comment only when
	// whitespace, a control character or the end of the input follows.
	dashNeedsSpace bool
	crEndsLine     bool // a lone carriage return terminates a line comment

	// Procedural-script features (see splitter_proc.go).
	// beginSemi: BEGIN; opens a block. T-SQL transactions need TRAN.
	beginSemi bool
	tsql      bool // GO batches; IF/WHILE/LOOP are not delimited by END IF etc.
	oracle    bool // DECLARE / IS|AS sections; "/" line terminator
	// topDeclare: a top-level DECLARE opens an anonymous block (MariaDB
	// sql_mode=ORACLE).
	topDeclare bool
	// topCompound: IF / WHILE / LOOP / REPEAT / FOR / CASE may start a
	// top-level compound statement (MariaDB, BigQuery); topLabels: so may a
	// label (BigQuery lbl: LOOP).
	topCompound bool
	topLabels   bool
	delimiter   bool // MySQL client DELIMITER directive
	noBlocks    bool // disable BEGIN…END tracking (unbalanced-script fallback)
	noParens    bool // ignore parentheses during the unbalanced-script fallback
}

// profileForDialect returns the feature flags for the named dialect. The
// lookup is case-insensitive and tolerant of the common aliases users pass
// through WithDialect.
func profileForDialect(dialect string) dialectProfile {
	switch d := sqldialect.Parse(dialect); d {
	case sqldialect.PostgreSQL:
		return dialectProfile{
			supportsDollarQuoting:       true,
			supportsEStrings:            true,
			supportsNestedBlockComments: true,
			crEndsLine:                  true,
		}
	case sqldialect.DuckDB:
		return dialectProfile{supportsDollarQuoting: true, supportsEStrings: true, crEndsLine: true}
	case sqldialect.Snowflake, sqldialect.Redshift:
		// Snowflake JavaScript/SQL procedure bodies and Redshift stored
		// procedure bodies are delimited by $$ ... $$.
		return dialectProfile{supportsDollarQuoting: true, bareDollarOnly: true, crEndsLine: d == sqldialect.Redshift}
	case sqldialect.MySQL:
		return dialectProfile{supportsBackticks: true, delimiter: true, hashComments: true, dashNeedsSpace: true}
	case sqldialect.MariaDB:
		return dialectProfile{supportsBackticks: true, delimiter: true, hashComments: true, dashNeedsSpace: true, topDeclare: true,
			topCompound: true}
	case sqldialect.BigQuery:
		// Backtick names, '#' comments and backslash escapes in both quote
		// styles, as the parser reads BigQuery; script blocks and compound
		// statements are one statement each.
		return dialectProfile{supportsBackticks: true, hashComments: true, backslashDouble: true,
			topCompound: true, topLabels: true}
	case sqldialect.ClickHouse:
		return dialectProfile{supportsBackticks: true}
	case sqldialect.SQLServer:
		return dialectProfile{supportsBrackets: true, tsql: true, beginSemi: true, supportsNestedBlockComments: true}
	case sqldialect.Oracle:
		return dialectProfile{oracle: true}
	default:
		return dialectProfile{}
	}
}

// splitWithProfile is the state machine. It walks src byte-by-byte, tracking
// which lexical context the cursor is inside (quoted string, comment,
// dollar-quote, etc.) and only emits a split when it sees a top-level ';'.
//
// Segments are emitted as src[start:i] slices of the input rather than being
// copied into a builder, and the result slice is presized from the number of
// ';' bytes in src (an upper bound on the segment count), so the function
// performs a single allocation. Empty input returns nil.
//
// The function is deliberately monolithic — extracting helpers would require
// sharing a lot of index state and would obscure the invariants. Each branch
// documents the transitions it performs so future readers do not have to
// reconstruct the logic from a stack trace.
func splitWithProfile(src string, p dialectProfile) []string {
	out, open := splitCore(src, p, nil)
	if open && p.beginSemi {
		// BEGIN; may have no END: retry with it as a statement of its own.
		p.beginSemi = false
		out, open = splitCore(src, p, nil)
	}
	if open {
		// Retry unbalanced blocks or parentheses once, ignoring nesting.
		// Each malformed fragment can then reach the parser for an error
		// without hiding later statements. At most three linear passes bound the work.
		p.noBlocks = true
		p.noParens = true
		out, _ = splitCore(src, p, nil)
	}
	return out
}

// scriptDirective records a client directive line consumed by splitCore: the
// verbatim line, the number of segments emitted before it, and the statement
// terminator in force after it ("" for the default ';').
type scriptDirective struct {
	before int
	text   string
	delim  string
}

// splitCore runs the state machine. open reports that the input ended inside
// an unclosed procedural block. When dirs is non-nil, every consumed client
// directive line (GO, DELIMITER, "/") is appended to it.
func splitCore(src string, p dialectProfile, dirs *[]scriptDirective) (out []string, open bool) {
	if len(src) == 0 {
		return nil, false
	}
	// Every ';' that terminates a segment is a literal ';' in src, so the
	// count is an upper bound on the number of emitted segments (semicolons
	// inside strings/comments are counted too). Presizing means the result
	// slice is the only allocation and never regrows.
	out = make([]string, 0, strings.Count(src, ";")+1)
	// start is the index in src where the current segment begins. Every
	// segment is the contiguous substring src[start:i], so no bytes are copied.
	start := 0
	parens := 0

	// Mutually-exclusive context flags. At most one of (inSingle, inDouble,
	// inBacktick, inBracket, inLine, dollarTag != "") is ever true at a time.
	// blockCommentDepth uses a depth counter instead of a bool because
	// PostgreSQL permits /* /* nested */ */.
	inSingle := false
	inDouble := false
	inBacktick := false
	inBracket := false
	inLine := false
	blockCommentDepth := 0
	dollarTag := "" // non-empty while inside a $tag$...$tag$ or $$...$$ block

	// eStringActive tracks whether the current single-quoted literal was
	// opened with an E-prefix (PostgreSQL): inside such strings a backslash
	// escapes the following byte, including '\''.
	eStringActive := false

	// Procedural-script state (splitter_proc.go). st tracks block nesting;
	// delim is the active MySQL client delimiter ("" means the default ';').
	var st procState
	st.init(p)
	firstInner := 0 // first ';' in a single MySQL compound body
	delim := ""
	// qMiss memoises failed Oracle q-quote searches so unterminated literals
	// cost O(n) in total instead of O(n) each (see oracleQuoteEnd).
	var qMiss [256]int

	i := 0
	if strings.HasPrefix(src, "\xef\xbb\xbf") {
		i = 3 // a UTF-8 byte order mark is not part of the first word
	}
	for i < len(src) {
		c := src[i]

		// ─── Inside a context: consume until we exit ──────────────────────
		switch {
		case inLine:
			if c == '\n' || c == '\r' && p.crEndsLine {
				inLine = false
			}
			i++
			continue

		case blockCommentDepth > 0:
			if p.supportsNestedBlockComments &&
				c == '/' && i+1 < len(src) && src[i+1] == '*' {
				blockCommentDepth++
				i += 2
				continue
			}
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				blockCommentDepth--
				i += 2
				continue
			}
			i++
			continue

		case dollarTag != "":
			// Closing tag must match exactly, including the surrounding '$'.
			if c == '$' && matchDollarTag(src, i, dollarTag) {
				i += len(dollarTag)
				dollarTag = ""
				continue
			}
			i++
			continue

		case inSingle:
			// Backslash dialects and PG E-strings escape the next byte (commonly \' for a
			// literal apostrophe). The quote we are escaping must not close
			// the string.
			if (eStringActive || p.supportsBackslash) && c == '\\' && i+1 < len(src) {
				i += 2
				continue
			}
			if c == '\'' {
				// Standard SQL doubled-quote escape `''` (works in every
				// dialect, including PG E-strings).
				if i+1 < len(src) && src[i+1] == '\'' {
					i += 2
					continue
				}
				inSingle = false
				eStringActive = false
			}
			i++
			continue

		case inDouble:
			if p.backslashDouble && c == '\\' && i+1 < len(src) {
				i += 2
				continue
			}
			if c == '"' {
				inDouble = false
			}
			i++
			continue

		case inBacktick:
			if c == '`' {
				inBacktick = false
			}
			i++
			continue

		case inBracket:
			if c == ']' {
				inBracket = false
			}
			i++
			continue
		}

		// ─── Top-level: look for openers and semicolons ───────────────────
		if delim != "" && strings.HasPrefix(src[i:], delim) {
			// MySQL client DELIMITER in force: only the custom delimiter
			// terminates a statement; ';' is ordinary text. A copy of the
			// delimiter inside a string, a quoted identifier or an open
			// comment is text. At top level the delimiter is matched before
			// any comment opener, as the mysql and mariadb clients do: with
			// DELIMITER / the "/" of "/*" ends the statement, and with
			// DELIMITER - so does the "-" of "-- " (checked on MySQL 8.4 and
			// MariaDB 11.8, #1049).
			out = append(out, src[start:i])
			i += len(delim)
			start = i
			continue
		}
		switch {
		case c == '-' && i+1 < len(src) && src[i+1] == '-' &&
			(!p.dashNeedsSpace || i+2 >= len(src) || src[i+2] <= ' ' || src[i+2] == 0x7f):
			inLine = true
			i += 2

		case c == '#' && p.hashComments:
			inLine = true
			i++

		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			blockCommentDepth = 1
			i += 2

		case c == '/' && p.oracle && delim == "":
			// SQL*Plus "/" on a line of its own ends the current statement
			// or PL/SQL block.
			if ls, le, ok := lineOnly(src, i, i+1); ok {
				out = appendNonBlank(out, src[start:ls])
				if dirs != nil {
					*dirs = append(*dirs, scriptDirective{len(out), src[ls:le], ""})
				}
				start, i = le, le
				st.reset()
				continue
			}
			i++

		case p.supportsEStrings && (c == 'E' || c == 'e') &&
			i+1 < len(src) && src[i+1] == '\'':
			// PG E'...'
			inSingle = true
			eStringActive = true
			i += 2

		case c == '\'':
			inSingle = true
			eStringActive = false
			i++

		case c == '"':
			inDouble = true
			i++

		case p.supportsBackticks && c == '`':
			inBacktick = true
			i++

		case p.supportsBrackets && c == '[':
			// T-SQL treats [] as identifier quoting. ANSI-land uses [] only
			// inside string literals, which we never reach here, so the guard
			// above is sufficient.
			inBracket = true
			i++

		case p.supportsDollarQuoting && c == '$':
			if p.bareDollarOnly && !bareDollarOpens(src, i) {
				i++
				continue
			}
			if tag, ok := readDollarTag(src, i); ok {
				dollarTag = tag
				i += len(tag)
				continue
			}
			i++

		case c == '(' && !p.noParens:
			parens++
			i++

		case c == ')' && !p.noParens:
			if parens > 0 {
				parens--
				if parens == 0 && st.mysql == mysqlParams {
					st.mysql = mysqlOptions
				}
			}
			i++

		case c == ';':
			if st.mysql == mysqlCompound && st.depth > 0 && firstInner <= start {
				firstInner = i
			}
			if delim != "" || parens > 0 || st.depth > 0 || (p.tsql && elseFollows(src, i+1)) {
				// Inside a custom-delimiter statement or an open block, or
				// T-SQL IF ... stmt; ELSE stmt.
				st.semicolon()
				i++
				continue
			}
			if next, ok := st.inOpenBody(src, i); ok {
				st.semicolon()
				i = next
				continue
			}
			out = append(out, src[start:i])
			i++
			start = i
			st.routine = routineNone
			st.semicolon()

		case isWordByte(c):
			j := i + 1
			for j < len(src) && isWordByte(src[j]) {
				j++
			}
			if c >= '0' && c <= '9' || prevIsQualifier(src, i) {
				if i > 0 && src[i-1] == '@' {
					st.variable(j)
				}
				i = j
				continue
			}
			word := src[i:j]
			if p.oracle && j < len(src) && src[j] == '\'' {
				// Oracle alternative quoting q'[...]' / nq'[...]': the body can
				// hold quotes and semicolons.
				if end, ok := oracleQuoteEnd(src, word, j, &qMiss); ok {
					i = end
					continue
				}
			}
			switch {
			case p.tsql && len(word) == 2 && asciiFold(word[0]) == 'g' && asciiFold(word[1]) == 'o':
				if ls, le, ok := goLine(src, i, j); ok {
					out = appendNonBlank(out, src[start:ls])
					if dirs != nil {
						*dirs = append(*dirs, scriptDirective{len(out), src[ls:le], ""})
					}
					start, i = le, le
					st.reset()
					continue
				}
			case p.delimiter && len(word) == 9 && equalFoldASCII(word, "delimiter"):
				if ls, le, d, ok := delimiterLine(src, i, j); ok {
					out = appendNonBlank(out, src[start:ls])
					if dirs != nil {
						*dirs = append(*dirs, scriptDirective{len(out), src[ls:le], d})
					}
					start, i = le, le
					delim = d
					st.reset()
					continue
				}
			}
			if st.on && delim == "" {
				if p.delimiter && parens == 0 {
					if st.depth == 0 {
						st.mysqlWord(src, i, j)
					} else if st.mysql == mysqlCompound && firstInner > start && st.stmtStart &&
						equalFoldASCII(word, "create") && mysqlRoutineFollows(src, j) {
						// The previous routine never closed. Resume after its
						// first ';' so the new routine keeps its own boundaries.
						out = append(out, src[start:firstInner])
						start, i = firstInner+1, firstInner+1
						st.reset()
						continue
					}
				}
				j = st.word(src, i, j)
			}
			i = j

		default:
			if st.on {
				st.punct(src, i)
			}
			i++
		}
	}

	open = st.depth > 0 || parens > 0
	if start < len(src) {
		out = append(out, src[start:])
	}
	return out, open
}

// bareDollarOpens reports whether the '$' at src[i] opens a bare $$ quote:
// it must be a doubled '$' that does not continue an identifier (Snowflake
// allows '$' inside identifiers such as a$b$c).
func bareDollarOpens(src string, i int) bool {
	if i+1 >= len(src) || src[i+1] != '$' {
		return false
	}
	return i == 0 || !(isWordByte(src[i-1]) || src[i-1] == '$')
}

// readDollarTag attempts to read a PostgreSQL dollar-quote opener starting at
// src[i] (which must be '$'). If the run is a valid opener it returns the
// full tag string (e.g. "$$" or "$outer$") and ok=true. Otherwise it returns
// ("", false) so the caller can treat the '$' as a literal character.
//
// A dollar-quote tag body may contain ASCII letters, digits, and underscores,
// but must NOT start with a digit — matching PostgreSQL's own lexer
// (src/backend/parser/scan.l). A bare "$$" is always valid.
func readDollarTag(src string, i int) (string, bool) {
	// src[i] == '$' by contract.
	if i+1 >= len(src) {
		return "", false
	}
	if src[i+1] == '$' {
		return "$$", true
	}
	// Scan body.
	j := i + 1
	if !isDollarTagStart(src[j]) {
		return "", false
	}
	j++
	for j < len(src) && isDollarTagCont(src[j]) {
		j++
	}
	if j >= len(src) || src[j] != '$' {
		return "", false
	}
	return src[i : j+1], true
}

// matchDollarTag reports whether src[i:] begins with the exact tag string.
// Tag matching is byte-exact; PG preserves case and treats $A$ and $a$ as
// distinct. Used to detect the closing tag while inside a dollar-quote.
func matchDollarTag(src string, i int, tag string) bool {
	if i+len(tag) > len(src) {
		return false
	}
	return src[i:i+len(tag)] == tag
}

// isDollarTagStart reports whether c may be the first byte of a dollar-quote
// tag body (the part between the two '$' delimiters). PG rules: ASCII letter
// or underscore; digits are NOT allowed at the start.
func isDollarTagStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

// isDollarTagCont reports whether c may appear in the body of a dollar-quote
// tag after the first byte. Letters, digits, and underscores are permitted.
func isDollarTagCont(c byte) bool {
	return isDollarTagStart(c) || (c >= '0' && c <= '9')
}

// oracleQuoteEnd reports where an Oracle alternative-quoting literal ends. word
// is the q or nq introducer (any case) and src[quote] the opening apostrophe
// right after it. The literal q'<d>...<d>' takes the delimiter d from the
// character after the apostrophe; ( [ { < pair with ) ] } >, any other
// non-blank character closes itself. The result is the index just past the
// closing apostrophe.
//
// miss remembers, per closing byte, the first start offset whose search for
// "<closer>'" reached the end of input without a match. Any later search for
// the same closer starts at or after that offset and must fail too, so it
// returns at once; an unterminated literal therefore costs one scan in total
// rather than one per occurrence. A failed literal is not a literal: the
// caller treats q as an ordinary word, exactly as before.
func oracleQuoteEnd(src, word string, quote int, miss *[256]int) (int, bool) {
	if !equalFoldASCII(word, "q") && !equalFoldASCII(word, "nq") {
		return 0, false
	}
	if quote+2 >= len(src) {
		return 0, false
	}
	open := src[quote+1]
	if open == ' ' || open == '\t' || open == '\n' || open == '\r' {
		return 0, false
	}
	closer := open
	switch open {
	case '(':
		closer = ')'
	case '[':
		closer = ']'
	case '{':
		closer = '}'
	case '<':
		closer = '>'
	}
	from := quote + 2
	if m := miss[closer]; m != 0 && from >= m {
		return 0, false
	}
	for k := from; k+1 < len(src); k++ {
		if src[k] == closer && src[k+1] == '\'' {
			return k + 2, true
		}
	}
	miss[closer] = from
	return 0, false
}
