// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package spellgate decides whether a format entry point runs
// formatter.RestoreSourceCase on the SQL it rendered.
//
// RestoreSourceCase puts back the source spelling of every case-significant
// word the renderer wrote in a canonical case. A parse may certify that the
// renderer already wrote every such word as in the source; the post-pass is
// then an identity and Finish skips it. The parser certifies format parses
// of queries (SELECT and set operations) whose syntax words are all spelled
// in upper case in the source (parsehook.ParseTokensForFormat), and the
// format entry points keep that only when the source comments come back
// unchanged (CommentsStable) and the quoting of the source comes back
// (QuotesKept); every other call restores, so formatting
// output is what it was.
//
// The mode switch is for tests and benchmarks only: ForceRestore restores
// whether or not the parse certified (the reference behaviour), and
// SkipRestore returns the renderer's output unchanged (the source-case oracle
// and the ceiling benchmarks). Change it only from sequential tests (not
// t.Parallel), as it applies to every format call in the process.
//
// Built with the gosqlx_spellcheck tag, Finish also runs the restore on the
// output of every certified call it skips and panics when that would change
// anything, so a test suite run with the tag checks the certification.
package spellgate

import (
	"strings"
	"sync/atomic"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Mode selects what Finish does with the rendered SQL.
type Mode uint32

const (
	// Normal restores unless the parse certified the output. It is the only
	// mode outside tests.
	Normal Mode = iota
	// ForceRestore always restores: formatting as it was before any parse
	// could certify (the reference the oracle compares against).
	ForceRestore
	// SkipRestore never restores: the renderer's output as is.
	SkipRestore
)

// String returns the mode's name.
func (m Mode) String() string {
	switch m {
	case Normal:
		return "Normal"
	case ForceRestore:
		return "ForceRestore"
	case SkipRestore:
		return "SkipRestore"
	}
	return "Mode(invalid)"
}

// countingBit is set in state while CountCertified runs.
const countingBit = 1 << 8

// state holds the Mode in its low byte and countingBit. It is zero in
// production, so Finish tests one word.
var state atomic.Uint32

// finished and certified count Finish calls while countingBit is set.
var finished, certified atomic.Uint64

// Set makes m the mode of every later Finish call and returns a function
// that puts the previous mode back. Use it from sequential tests and
// benchmarks only.
func Set(m Mode) (restore func()) {
	if m > SkipRestore {
		panic("spellgate: invalid mode")
	}
	for {
		old := state.Load()
		if state.CompareAndSwap(old, old&^0xff|uint32(m)) {
			prev := Mode(old & 0xff)
			return func() { Set(prev) }
		}
	}
}

// Current returns the mode Finish applies.
func Current() Mode {
	return Mode(state.Load() & 0xff)
}

// CountCertified runs fn and returns how many Finish calls it made and how
// many of them were certified. Calls from other goroutines while fn runs are
// counted too, so use it from sequential tests only.
func CountCertified(fn func()) (calls, certifiedCalls uint64) {
	finished.Store(0)
	certified.Store(0)
	state.Or(countingBit)
	defer state.And(^uint32(countingBit))
	fn()
	return finished.Load(), certified.Load()
}

// Finish returns the formatted SQL a format entry point hands back for out,
// which it rendered: restore(out) (RestoreSourceCase with the source tokens)
// unless the parse certified that out already has every source spelling.
// restore is called at most once.
func Finish(out string, isCertified bool, restore func(string) string) string {
	// Production: Normal mode, no counting, no shadow check: one atomic
	// load before the restore. restore does not escape, so an entry
	// point's closure stays on its stack.
	if state.Load() != 0 || shadowCheck {
		return finishChecked(out, isCertified, restore)
	}
	if !isCertified {
		out = restore(out)
	}
	return out
}

// finishChecked is Finish in a test mode, while counting, or with the
// shadow check built in.
func finishChecked(out string, isCertified bool, restore func(string) string) string {
	s := state.Load()
	if s&countingBit != 0 {
		finished.Add(1)
		if isCertified {
			certified.Add(1)
		}
	}
	switch Mode(s & 0xff) {
	case ForceRestore:
		return restore(out)
	case SkipRestore:
		return out
	}
	if !isCertified {
		return restore(out)
	}
	if shadowCheck {
		checkShadow(out, restore(out))
	}
	return out
}

// CommentsStable reports whether the formatter writes every comment of
// comments back as one comment, so that its words stay out of
// RestoreSourceCase's pairing as they are in the source. The formatter only
// rewrites a comment's CR line endings to LF; a CR inside a -- or # comment
// (one not ending it) then ends the comment early and moves the rest of its
// text into the SQL. A certified parse holds only when this is true.
func CommentsStable(comments []models.Comment) bool {
	for i := range comments {
		text := comments[i].Text
		if strings.HasPrefix(text, "/*") {
			continue
		}
		if j := strings.IndexByte(text, '\r'); j >= 0 && j != len(text)-1 {
			return false
		}
	}
	return true
}

// Certificate is what a format parse vouches for (see
// internal/parsehook.ParseTokensForFormat): OK reports that the renderer
// writes every case-significant source word as the source spells it, and
// Literals and Delimited count the string literals and the delimited tokens
// ('"', '`' or brackets, or backquotes the tokenizer dropped) of the source
// tokens, which the format entry points check against the formatted SQL
// (Quoted).
type Certificate struct {
	OK                  bool
	Literals, Delimited int
}

// QuotesKept reports whether out, the SQL rendered in dialect (resolved, not
// an alias) from the source tokens src that c counts, writes back the
// quoting of the source, read with the dialect's tokenizer, so a certified
// parse still holds (see pkg/formatter's sourceQuotesKept,
// which sets it). It is nil until pkg/formatter is linked.
var QuotesKept func(out string, src []models.TokenWithSpan, dialect string, c Certificate) bool

// Quoted reports whether c certifies out: c.OK and QuotesKept(out, src,
// dialect, c). A nil QuotesKept certifies nothing.
func Quoted(c Certificate, out string, src []models.TokenWithSpan, dialect string) bool {
	return c.OK && QuotesKept != nil && QuotesKept(out, src, dialect, c)
}
