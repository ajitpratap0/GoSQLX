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

// Package leakcheck lets tests assert that shutting down a server or session
// left no leaked goroutines behind.
//
// It reads the runtime's "goroutineleak" profile (runtime/pprof).
// Looking the profile up runs a garbage collection that marks every goroutine
// blocked on a channel, mutex or other primitive that no runnable goroutine
// can reach as leaked: such a goroutine can never wake up. Goroutines that are
// merely slow to exit, or wait on a timer or I/O, are not reported, so the
// check does not need sleeps or retries.
//
// The profile is process-wide and a leaked goroutine stays leaked, so a check
// only fails on stacks with a frame from one of the given module prefixes
// (by default GoSQLX itself). A leak in an earlier test of the same package
// that matches still fails every later check; the failure prints the stack.
package leakcheck

import (
	"bytes"
	"errors"
	"runtime/pprof"
	"strings"
	"testing"
)

// Module is the import path prefix of GoSQLX code.
const Module = "github.com/ajitpratap0/GoSQLX/"

// Find returns the goroutineleak profile records (one per distinct stack,
// with its count line) that contain a frame whose function name starts with
// one of prefixes, or with Module when no prefix is given.
func Find(prefixes ...string) ([]string, error) {
	if len(prefixes) == 0 {
		prefixes = []string{Module}
	}
	p := pprof.Lookup("goroutineleak")
	if p == nil {
		return nil, errors.New(`leakcheck: runtime/pprof has no "goroutineleak" profile`)
	}
	var buf bytes.Buffer
	if err := p.WriteTo(&buf, 1); err != nil {
		return nil, err
	}
	var leaks []string
	for _, rec := range records(buf.String()) {
		if matches(rec, prefixes) {
			leaks = append(leaks, rec)
		}
	}
	return leaks, nil
}

// Check fails t if the goroutineleak profile reports a goroutine whose stack
// contains a frame from one of prefixes (Module by default). Call it after
// the server or session under test has been shut down.
func Check(t testing.TB, prefixes ...string) {
	t.Helper()
	leaks, err := Find(prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaks) > 0 {
		t.Errorf("leakcheck: %d leaked goroutine stack(s):\n\n%s", len(leaks), strings.Join(leaks, "\n\n"))
	}
}

// records splits a debug=1 count profile into its stack records. Each record
// starts with a "<count> @ <pcs>" line followed by "#\t<pc>\t<func>\t<file>"
// frame lines.
func records(profile string) []string {
	var recs []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			recs = append(recs, strings.Join(cur, "\n"))
			cur = nil
		}
	}
	for line := range strings.Lines(profile) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.Contains(line, " @ ") && !strings.HasPrefix(line, "#"):
			flush()
			cur = append(cur, line)
		case strings.HasPrefix(line, "#") && len(cur) > 0:
			cur = append(cur, line)
		}
	}
	flush()
	return recs
}

// matches reports whether rec has a frame whose function starts with one of
// prefixes.
func matches(rec string, prefixes []string) bool {
	for line := range strings.Lines(rec) {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		// "#", pc, function, file:line
		if len(fields) < 3 || fields[0] != "#" {
			continue
		}
		fn := strings.TrimSpace(fields[2])
		for _, p := range prefixes {
			if strings.HasPrefix(fn, p) {
				return true
			}
		}
	}
	return false
}
