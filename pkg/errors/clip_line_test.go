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

import "strings"

// clipLine is the allocating reference form of clipBounds and writeClipped,
// kept for tests that want the displayed text as a string. It returns the text
// to display for line given the byte offset off of the error (see
// columnToByte): lines of at most contextMaxLine bytes verbatim, longer ones
// cut around off with contextEllipsis marking each cut side. start is the byte
// index in line where the text begins and prefixLen the length of the leading
// ellipsis (0 or len(contextEllipsis)).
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
