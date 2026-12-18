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

package errors

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Bounded SQL context rendering (#615).
//
// Error messages show the offending source line plus its neighbours with a caret
// under the error column. Rendering those lines verbatim, and padding the caret
// with Column-1 spaces, makes the size of the message proportional to the size
// of the input: a single 100 KB line used to yield a ~205 KB error string, and a
// 1 MiB line a ~2 MiB one. The helpers below clip long lines to a window around
// the error column so the context block has a fixed upper bound.
const (
	// contextRadius is the number of bytes shown on each side of the error column
	// when a line has to be clipped.
	contextRadius = 60
	// contextMaxLine is the longest line (in bytes) that is rendered verbatim.
	contextMaxLine = 2 * contextRadius
	// contextEllipsis marks the side(s) of a clipped line that were cut off.
	contextEllipsis = "..."
)

// appendLines appends the lines first..last of sql to dst, exactly as lineRange
// returns them, and returns the extended slice. It returns nil when first is
// past the last line or last < first. Callers that pass a stack-backed dst
// render the context block without a heap-allocated line slice.
func appendLines(dst []string, sql string, first, last int) []string {
	if first < 1 {
		first = 1
	}
	if last < first {
		return nil
	}
	rest := sql
	for i := 1; i < first; i++ {
		idx := strings.IndexByte(rest, '\n')
		if idx < 0 {
			return nil
		}
		rest = rest[idx+1:]
	}
	for n := first; n <= last; n++ {
		idx := strings.IndexByte(rest, '\n')
		if idx < 0 {
			dst = append(dst, rest)
			break
		}
		dst = append(dst, rest[:idx])
		rest = rest[idx+1:]
	}
	return dst
}

// columnToByte maps the 0-based column col (Column-1) to a byte offset in line.
// models.Location.Column counts one column per byte, a tab included (see
// tokenizer.toSQLPosition), so the offset is col itself, clamped to
// [0, len(line)].
func columnToByte(line string, col int) int {
	if col <= 0 {
		return 0
	}
	if col > len(line) {
		return len(line)
	}
	return col
}

// clipLine returns the text to display for line, given the byte offset off of the
// error within it (see columnToByte). Lines of at most contextMaxLine bytes are
// returned verbatim. Longer lines are cut to about contextRadius bytes on either
// side of off, on UTF-8 boundaries, with contextEllipsis marking each cut side;
// the byte at off is always kept. start is the byte index in line where the
// displayed text begins and prefixLen is the length of the leading ellipsis (0 or
// len(contextEllipsis)).
func clipLine(line string, off int) (display string, start, prefixLen int) {
	if len(line) <= contextMaxLine {
		return line, 0, 0
	}
	start, end := clipBounds(line, off)
	var sb strings.Builder
	sb.Grow(end - start + 2*len(contextEllipsis))
	prefixLen = writeClipped(&sb, line, start, end)
	return sb.String(), start, prefixLen
}

// clipBounds returns the byte range [start, end) of line that clipLine shows.
// It never allocates: lines of at most contextMaxLine bytes yield the whole
// line, and longer ones a window of about contextRadius bytes on either side of
// off, snapped to UTF-8 boundaries.
func clipBounds(line string, off int) (start, end int) {
	if len(line) <= contextMaxLine {
		return 0, len(line)
	}
	center := max(off, 0)
	if center > len(line) {
		center = len(line)
	}
	start = max(center-contextRadius, 0)
	end = center + contextRadius
	if end > len(line) {
		end = len(line)
	}
	// Snap both cuts to rune boundaries. Valid UTF-8 never needs more than
	// utf8.UTFMax-1 steps; bounding the scans keeps start <= end (and the window
	// size bounded) on invalid input such as a long run of continuation bytes.
	// A start of 0 is not a cut and is left alone, and start never moves past
	// the error byte, so an invalid byte at the error position stays visible.
	for i := 0; i < utf8.UTFMax-1 && start > 0 && start < center && start < end && !utf8.RuneStart(line[start]); i++ {
		start++
	}
	for i := 0; i < utf8.UTFMax-1 && end > start && end < len(line) && !utf8.RuneStart(line[end]); i++ {
		end--
	}
	return start, end
}

// writeClipped writes line[start:end] to sb, wrapped in contextEllipsis on each
// side that was cut off, and returns the length of the leading ellipsis (0 or
// len(contextEllipsis)). Nothing is allocated beyond sb's own growth.
func writeClipped(sb *strings.Builder, line string, start, end int) (prefixLen int) {
	if start > 0 {
		sb.WriteString(contextEllipsis)
		prefixLen = len(contextEllipsis)
	}
	sb.WriteString(line[start:end])
	if end < len(line) {
		sb.WriteString(contextEllipsis)
	}
	return prefixLen
}

// writeCaretPad writes the whitespace that goes between the gutter and the
// caret line straight into sb. col is the 0-based column (Column-1) and off the
// byte offset it maps to in line (see columnToByte); displayLen is the length of
// the displayed text, and start and prefixLen come from clipLine.
//
// The padding mirrors the text before the error: a tab stays a tab and every
// other byte becomes a space, so the caret lines up under the error byte
// whatever tab width the viewer uses (the gutter on both rows has the same
// width, so tab stops agree). Verbatim lines keep the historical Column-1
// padding, extended with spaces when the column lies past the end of the line.
// For clipped lines the padding covers the shown text before off, plus the
// leading ellipsis, and is bounded by the length of the shown text, so the caret
// line is bounded too.
func writeCaretPad(sb *strings.Builder, line string, col, off, displayLen, start, prefixLen int, verbatim bool) {
	if col < 0 {
		col = 0
	}
	if verbatim {
		if col > contextMaxLine {
			col = contextMaxLine
		}
		n := col
		if n > len(line) {
			n = len(line)
		}
		writeMirrorWhitespace(sb, line[:n])
		writeRepeated(sb, spaces, col-n)
		return
	}
	if off < start {
		off = start
	}
	if off > len(line) {
		off = len(line)
	}
	// The padding is prefixLen spaces followed by the mirrored text before off,
	// truncated to the length of the shown text.
	limit := displayLen
	pre := minInt(prefixLen, limit)
	writeRepeated(sb, spaces, pre)
	if rest := limit - pre; rest > 0 {
		seg := line[start:off]
		if len(seg) > rest {
			seg = seg[:rest]
		}
		writeMirrorWhitespace(sb, seg)
	}
}

// Fixed runs that writeRepeated slices from, so padding and caret runs (which
// are bounded by contextMaxLine) are written without allocating.
const (
	spaces = "                                                                                                                                " // 128
	carets = "^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^" // 128
)

// writeRepeated writes n copies of the single byte repeated throughout run
// (spaces or carets) to sb.
func writeRepeated(sb *strings.Builder, run string, n int) {
	for n > 0 {
		k := minInt(n, len(run))
		sb.WriteString(run[:k])
		n -= k
	}
}

// writeMirrorWhitespace writes s with each tab kept and every other byte
// replaced by a space.
func writeMirrorWhitespace(sb *strings.Builder, s string) {
	for len(s) > 0 {
		i := strings.IndexByte(s, '\t')
		if i < 0 {
			writeRepeated(sb, spaces, len(s))
			return
		}
		writeRepeated(sb, spaces, i)
		sb.WriteByte('\t')
		s = s[i+1:]
	}
}

// minInt returns the smaller of a and b. The package's three-argument min in
// hints.go shadows the builtin, so the two-argument form is spelled out here.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// clampHighlight bounds the caret run length to [1, contextMaxLine].
func clampHighlight(n int) int {
	if n < 1 {
		return 1
	}
	if n > contextMaxLine {
		return contextMaxLine
	}
	return n
}

// renderContext writes the source context block for loc to sb: linesBefore lines
// before the error line, the error line, a caret indicator (when loc.Column > 0)
// and linesAfter lines after it, each prefixed by a right-aligned line number
// gutter. Lines longer than contextMaxLine bytes are clipped around the error
// column (see clipLine), so the output size does not depend on the input size.
//
// It returns the number of lines written after the error line, and ok=false (with
// nothing written) when sql is empty or loc does not address a line of sql.
func renderContext(sb *strings.Builder, sql string, loc models.Location, highlightLen, linesBefore, linesAfter int) (afterPrinted int, ok bool) {
	return renderContextOpt(sb, sql, loc, highlightLen, linesBefore, linesAfter, false)
}

// renderContextOpt is renderContext with one extra option: when trimFinalNewline
// is set and lines after the error line were written, the newline that ends the
// last of them is left out. (*Error).Error uses it to get the same text as
// trimming the suffix, without a second pass over the output.
func renderContextOpt(sb *strings.Builder, sql string, loc models.Location, highlightLen, linesBefore, linesAfter int, trimFinalNewline bool) (afterPrinted int, ok bool) {
	if sql == "" || loc.Line <= 0 || loc.Line > len(sql)+1 {
		return 0, false
	}
	if linesBefore < 0 {
		linesBefore = 0
	}
	if linesAfter < 0 {
		linesAfter = 0
	}
	if linesAfter > len(sql)+1 {
		linesAfter = len(sql) + 1
	}

	first := max(loc.Line-linesBefore, 1)
	var lineBuf [8]string // enough for the usual 1+1+1 window; append grows it otherwise
	lines := appendLines(lineBuf[:0], sql, first, loc.Line+linesAfter)
	errIdx := loc.Line - first
	if errIdx >= len(lines) {
		return 0, false
	}

	endLine := first + len(lines) - 1
	width := max(decimalWidth(endLine), 2)
	off := loc.Column - 1
	afterPrinted = len(lines) - errIdx - 1
	trim := trimFinalNewline && afterPrinted > 0

	sb.WriteString("\n")
	for i, line := range lines {
		num := first + i
		b := columnToByte(line, off)
		start, end := clipBounds(line, b)
		sb.WriteString("  ")
		writeLineNumber(sb, num, width)
		sb.WriteString(" | ")
		before := sb.Len()
		prefixLen := writeClipped(sb, line, start, end)
		displayLen := sb.Len() - before
		if !(trim && i == len(lines)-1) {
			sb.WriteByte('\n')
		}

		if i == errIdx && loc.Column > 0 {
			writeRepeated(sb, spaces, len("  ")+width+len(" | "))
			writeCaretPad(sb, line, off, b, displayLen, start, prefixLen, len(line) <= contextMaxLine)
			writeRepeated(sb, carets, clampHighlight(highlightLen))
			sb.WriteByte('\n')
		}
	}
	return afterPrinted, true
}

// decimalWidth returns the number of bytes strconv.Itoa(n) produces.
func decimalWidth(n int) int {
	var buf [20]byte
	return len(strconv.AppendInt(buf[:0], int64(n), 10))
}

// writeLineNumber writes n right-aligned in a field of the given width, as
// fmt's "%*d" does.
func writeLineNumber(sb *strings.Builder, n, width int) {
	var buf [20]byte
	digits := strconv.AppendInt(buf[:0], int64(n), 10)
	writeRepeated(sb, spaces, width-len(digits))
	sb.Write(digits)
}
