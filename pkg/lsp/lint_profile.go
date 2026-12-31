// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// formatSettings holds the client's gosqlx.format options. A zero indent means
// the client set none, so the request's editor tab size applies. The formatter
// writes keywords in upper case unless lowercase is set.
type formatSettings struct {
	indent    int
	lowercase bool
}

// maxIndentSize matches the range the VS Code extension accepts.
const maxIndentSize = 16

// update applies the keys present in options. A null value restores the
// default; a missing key or a value of the wrong type or range changes nothing.
func (f *formatSettings) update(options map[string]any) {
	if v, ok := options["indentSize"]; ok {
		if n, isNum := v.(float64); v == nil {
			f.indent = 0
		} else if isNum && n >= 1 && n <= maxIndentSize && n == float64(int(n)) {
			f.indent = int(n)
		}
	}
	if v, ok := options["uppercaseKeywords"]; ok {
		if b, isBool := v.(bool); isBool || v == nil {
			f.lowercase = isBool && !b
		}
	}
}

func (h *Handler) formatSettings() formatSettings {
	h.dialectMu.RLock()
	defer h.dialectMu.RUnlock()
	return h.format
}

// diagnosticSettings is snapshotted for a whole validation, including the
// debounce interval. A combined configuration change replaces them together.
type diagnosticSettings struct {
	dialect keywords.SQLDialect
	profile string
	// disabled is set by validation.enable=false: no syntax or lint diagnostics.
	disabled bool
	// files finds the .gosqlx.yml of a document. A nil files uses none.
	files *lintConfigFiles
	// revision changes with every report that a configuration file changed, so
	// that diagnostics computed before it are dropped like those of older
	// settings.
	revision int
}

func (h *Handler) diagnosticSettings() diagnosticSettings {
	h.dialectMu.RLock()
	defer h.dialectMu.RUnlock()
	return h.settings
}

// An absent dialect, and an absent or invalid profile or validation.enable,
// preserve their old values. diagnosticsChanged reports a change to either of
// the last two.
func (h *Handler) configure(d keywords.SQLDialect, options any) (dialectChanged, diagnosticsChanged bool) {
	opts, _ := options.(map[string]any)
	profile, _ := opts["lintProfile"].(string)
	h.dialectMu.Lock()
	defer h.dialectMu.Unlock()
	old := h.settings
	if d != "" {
		h.settings.dialect = d
	}
	format, _ := opts["format"].(map[string]any)
	h.format.update(format)
	switch profile {
	case "off", "core", "full":
		h.settings.profile = profile
	}
	validation, _ := opts["validation"].(map[string]any)
	if enable, ok := validation["enable"].(bool); ok {
		h.settings.disabled = !enable
	}
	return old.dialect != h.settings.dialect,
		old.profile != h.settings.profile || old.disabled != h.settings.disabled
}

func (cfg diagnosticSettings) lint(uri, content string, utf8Pos bool) []Diagnostic {
	path := uriPath(uri)
	settings := cfg.files.forFile(path)
	if path != "" && settings.ShouldIgnore(path) {
		return nil
	}
	l := linter.New(settings.BuiltinRules(cfg.profile == "full", rules.DefaultCoreConfig())...)
	if !usesDefaultPipeline(cfg.dialect) {
		l.SetDialect(cfg.dialect)
	}
	result := l.LintString(content, uri)
	if result.Error != nil || result.SyntaxError() != nil || len(result.Violations) == 0 {
		return nil
	}
	lines := strings.Split(content, "\n")
	// Rules report independently. In source order we can convert only the
	// gap since the previous finding, avoiding repeated scans of long lines.
	slices.SortStableFunc(result.Violations, func(a, b linter.Violation) int {
		return cmp.Or(cmp.Compare(a.Location.Line, b.Location.Line), cmp.Compare(a.Location.Column, b.Location.Column))
	})
	lastRow, offset, col := -1, 0, 0
	diagnostics := make([]Diagnostic, 0, len(result.Violations))
	for _, v := range result.Violations {
		severity := SeverityInformation
		switch v.Severity {
		case linter.SeverityError:
			severity = SeverityError
		case linter.SeverityWarning:
			severity = SeverityWarning
		}
		// Violations give a 1-based byte location without an end. Underline
		// one complete rune, even when L005's byte limit splits a rune.
		row := min(max(v.Location.Line-1, 0), len(lines)-1)
		line := strings.TrimSuffix(lines[row], "\r")
		start := min(max(v.Location.Column-1, 0), len(line))
		for start > 0 && start < len(line) && !utf8.RuneStart(line[start]) {
			start--
		}
		_, width := utf8.DecodeRuneInString(line[start:])
		if row != lastRow || start < offset {
			lastRow, offset, col = row, 0, 0
		}
		col += colLen(line[offset:start], utf8Pos)
		offset = start
		diagnostics = append(diagnostics, Diagnostic{
			Source: "gosqlx", Code: v.Rule, Message: v.Message, Severity: severity,
			Range: Range{
				Start: Position{Line: row, Character: col},
				End:   Position{Line: row, Character: col + colLen(line[start:start+width], utf8Pos)},
			},
		})
	}
	return diagnostics
}
