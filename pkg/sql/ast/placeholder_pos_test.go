// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// TestPlaceholderSourcePos checks NewPlaceholder records the position, that
// other literals report none, and that the position stays out of the string
// metadata (DialectExtras compares equal to the zero value).
func TestPlaceholderSourcePos(t *testing.T) {
	pos := models.Location{Line: 3, Column: 14}
	p := NewPlaceholder("?", pos)
	if p.Type != "placeholder" || p.Value != "?" {
		t.Fatalf("NewPlaceholder = %+v", p)
	}
	if got := p.SourcePos(); got != pos {
		t.Errorf("SourcePos = %+v, want %+v", got, pos)
	}
	p.Value = "$1"
	if got := p.SourcePos(); got != pos {
		t.Errorf("SourcePos after a new value = %+v, want %+v", got, pos)
	}
	for _, l := range []*LiteralValue{nil, {Value: "x", Type: "string"}, {Value: "?", Type: "placeholder"}} {
		if got := l.SourcePos(); got != (models.Location{}) {
			t.Errorf("SourcePos(%+v) = %+v, want zero", l, got)
		}
	}
	if x := p.DialectExtras(); x.Prefix != "" || x.RawBackslash || x.BackslashQuote || x.RawControl {
		t.Errorf("DialectExtras = %+v, want no string metadata", x)
	}
}
