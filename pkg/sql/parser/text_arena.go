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

package parser

import "strings"

// maxTextChunk bounds the chunks of a textArena, and so the memory that one
// string kept from a parse, or an idle pooled parser, can keep alive.
const maxTextChunk = 512

// textArena builds short strings, such as dbo.orders, as parts of shared
// chunks, so that a script with hundreds of qualified names needs a few
// allocations for them. A chunk is as large as all the text built before it,
// so a parser used for one name allocates only that name. Bytes already
// handed out are never written again.
type textArena struct {
	chunk strings.Builder
	total int
}

// join is strings.Join(parts, sep) for two or more parts.
func (a *textArena) join(parts []string, sep string) string {
	n := len(sep) * (len(parts) - 1)
	for _, part := range parts {
		n += len(part)
	}
	start := a.reserve(n)
	for i, part := range parts {
		if i > 0 {
			a.chunk.WriteString(sep)
		}
		a.chunk.WriteString(part)
	}
	return a.chunk.String()[start:]
}

// copy returns string(b).
func (a *textArena) copy(b []byte) string {
	start := a.reserve(len(b))
	a.chunk.Write(b)
	return a.chunk.String()[start:]
}

// reserve makes room for n bytes and returns where they start in the chunk.
func (a *textArena) reserve(n int) int {
	if a.chunk.Cap()-a.chunk.Len() < n {
		a.chunk.Reset()
		a.chunk.Grow(max(n, min(a.total, maxTextChunk)))
	}
	a.total += n
	return a.chunk.Len()
}
