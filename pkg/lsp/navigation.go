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

package lsp

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

type renameRefusal struct{ message string }

func (e *renameRefusal) Error() string        { return e.message }
func refuse(format string, args ...any) error { return &renameRefusal{fmt.Sprintf(format, args...)} }

func (h *Handler) navigation(method string, params json.RawMessage) (any, error) {
	var p struct {
		ReferenceParams
		NewName string `json:"newName"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	uri := p.TextDocument.URI
	doc, ok := h.server.Documents().Get(uri)
	// A typed nil keeps "result": null on the wire with Response.omitempty.
	var empty *Range
	rename := method == "textDocument/rename"
	if !ok || len(doc.Content) > h.server.MaxDocumentSizeBytes() {
		if rename {
			return nil, refuse("Open a document within the size limit to rename a symbol.")
		}
		return empty, nil
	}
	utf8Pos := h.utf8Pos()
	lines := doc.Lines
	r := resolveSymbols(doc.Content, h.currentDialect())
	offset := positionToOffset(lines, p.Position, utf8Pos)
	s := r.lookup(offset)
	if s == nil || p.Position.Line < 0 || p.Position.Line >= len(lines) || p.Position.Character < 0 {
		if rename {
			return nil, refuse("Choose a table, view, table alias or CTE name to rename.")
		}
		return empty, nil
	}
	if rename {
		edits, err := r.rename(s, p.NewName, utf8Pos)
		if err != nil {
			return nil, err
		}
		return WorkspaceEdit{Changes: map[string][]TextEdit{uri: edits}}, nil
	}
	position := orderedPositions(doc.Content, utf8Pos)
	var locations []Location
	for _, o := range s.occurrences {
		if method == "textDocument/prepareRename" {
			if offset >= o.start && offset <= o.end {
				return Range{Start: position(o.start), End: position(o.end)}, nil
			}
			continue
		}
		if method == "textDocument/definition" && !o.isDefinition || method == "textDocument/references" && o.isDefinition && !p.Context.IncludeDeclaration {
			continue
		}
		locations = append(locations, Location{URI: uri, Range: Range{Start: position(o.start), End: position(o.end)}})
	}
	return locations, nil
}

// Occurrences are emitted in source order. Convert each intervening span
// only once, even on a single line containing thousands of references.
func orderedPositions(content string, utf8Pos bool) func(int) Position {
	var pos Position
	last := 0
	return func(offset int) Position {
		part := content[last:offset]
		if i := strings.LastIndexByte(part, '\n'); i >= 0 {
			pos.Line += strings.Count(part, "\n")
			pos.Character = 0
			part = part[i+1:]
		}
		pos.Character += byteToCol(part, len(part), utf8Pos)
		last = offset
		return pos
	}
}

func acceptsDelimiter(q byte, d keywords.SQLDialect) bool {
	switch q {
	case '[':
		return d == "sqlserver" || d == "sqlite"
	case '`':
		return d == "mysql" || d == "mariadb" || d == "bigquery" || d == "sqlite" || d == "clickhouse" || d == "generic"
	case '"':
		return d != "bigquery" && d != "mysql" && d != "mariadb"
	}
	return false
}

func renameName(raw string, d keywords.SQLDialect) (string, byte, error) {
	invalid := refuse("Use a non-reserved identifier or put the new name in quotes accepted by %s.", d)
	if raw == "" || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return "", 0, invalid
	}
	q := raw[0]
	if q == '"' || q == '[' || q == '`' {
		if !acceptsDelimiter(q, d) {
			return "", 0, invalid
		}
		if len(raw) < 3 || raw[len(raw)-1] != closing(q) {
			return "", 0, invalid
		}
		end := string(closing(q))
		if strings.Contains(strings.ReplaceAll(raw[1:len(raw)-1], end+end, ""), end) {
			return "", 0, invalid
		}
		if d == "bigquery" && strings.Contains(raw, ".") {
			return "", 0, refuse("Choose a single name without a project or dataset prefix.")
		}
		return unquoteName(raw, q), q, nil
	}
	for i, c := range raw {
		if i == 0 && !nameStart(c) || !namePart(c) {
			return "", 0, invalid
		}
	}
	if namequote.IsEngineReserved(raw, d) || keywords.New(d, true).IsReserved(raw) {
		return "", 0, invalid
	}
	return raw, 0, nil
}

func (r *symbolTable) rename(s *symbol, newName string, utf8Pos bool) ([]TextEdit, error) {
	edits := []TextEdit{}
	if newName != "" && newName == r.content[s.occurrences[0].start:s.occurrences[0].end] {
		return edits, nil
	}
	name, q, err := renameName(newName, r.d)
	if err != nil {
		return nil, err
	}
	// Every spelling must still identify the same object, even if some
	// occurrences keep delimiters that change case folding.
	var expected string
	var copySQL strings.Builder
	position := orderedPositions(r.content, utf8Pos)
	last := 0
	for _, t := range r.tokens {
		if t.sym != s {
			continue
		}
		replacement := newName
		delimiter := q
		if t.quote != 0 {
			delimiter = t.quote
		}
		key := foldName(name, delimiter, r.d)
		if expected != "" && expected != key {
			return nil, refuse("Quoted and unquoted references would name different objects. Put the new name in quotes.")
		}
		expected = key
		if t.quote != 0 {
			close := string(closing(t.quote))
			replacement = strings.ReplaceAll(name, close, close+close)
			if t.path == "" {
				replacement = string(t.quote) + replacement + close
			}
		}
		if replacement == r.content[t.start:t.end] {
			continue
		}
		if copySQL.Len()+t.start-last+len(replacement) > MaxDocumentSize {
			return nil, refuse("The renamed document would exceed the size limit.")
		}
		edits = append(edits, TextEdit{Range: Range{Start: position(t.start), End: position(t.end)}, NewText: replacement})
		copySQL.WriteString(r.content[last:t.start])
		copySQL.WriteString(replacement)
		last = t.end
	}
	if len(edits) == 0 {
		return edits, nil
	}
	if s.unsure != 0 {
		return nil, refuse("Cannot safely rename %s. Check the possible reference on line %d.", s.kind, s.unsure)
	}
	if copySQL.Len()+len(r.content)-last > MaxDocumentSize {
		return nil, refuse("The renamed document would exceed the size limit.")
	}
	copySQL.WriteString(r.content[last:])
	updated := copySQL.String()
	after := resolveSymbols(updated, r.d)
	if !r.sameBindings(after) {
		return nil, refuse("The name is already used here or would change which object a reference names.")
	}
	_, beforeErrors := parseWithRecoveryForDialect(r.content, r.d)
	_, afterErrors := parseWithRecoveryForDialect(updated, r.d)
	if len(afterErrors) > len(beforeErrors) {
		return nil, refuse("Renaming would introduce a SQL syntax error. Try putting the name in quotes.")
	}
	return edits, nil
}

// Token ordinals survive a single-identifier replacement. Require a
// bijection in both directions so neither merges nor splits go unnoticed.
func (r *symbolTable) sameBindings(after *symbolTable) bool {
	if len(r.tokens) != len(after.tokens) {
		return false
	}
	forward, back := map[*symbol]*symbol{}, map[*symbol]*symbol{}
	for i, t := range r.tokens {
		a, b := t.sym, after.tokens[i].sym
		if a == nil || b == nil {
			if a != b {
				return false
			}
			continue
		}
		if a.kind != b.kind || t.def != after.tokens[i].def || a.unsure == 0 && b.unsure != 0 || forward[a] != nil && forward[a] != b || back[b] != nil && back[b] != a {
			return false
		}
		forward[a] = b
		back[b] = a
	}
	return true
}
