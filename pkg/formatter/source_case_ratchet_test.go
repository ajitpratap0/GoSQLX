// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
)

const canonicalisedHeader = `# Words the renderer writes in a canonical (upper) case whatever their source
# spelling, so RestoreSourceCase changes them in render-only output. One word
# per line, sorted. Checked by TestFormat_SourceCaseOracle (T2); a word may
# leave the list only when the parser records its source spelling. Rewrite
# with: go test ./pkg/formatter -run TestFormat_SourceCaseOracle -update-source-case
`

const pairingHeader = `# Classes (words, ignoring case) whose source spellings RestoreSourceCase
# pairs with different output occurrences than the renderer wrote them at:
# the renderer reorders, adds or drops occurrences of the class. A gate that
# skips RestoreSourceCase must taint these constructs. Word and kinds,
# tab-separated, sorted. Checked by TestFormat_SourceCaseOracle (T2). Rewrite
# with: go test ./pkg/formatter -run TestFormat_SourceCaseOracle -update-source-case
`

// readRatchetList returns the non-comment lines of a ratchet file.
func readRatchetList(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("%v (rewrite it with -update-source-case)", err)
	}
	defer f.Close()
	var lines []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if line := s.Text(); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// writeRatchetList rewrites a ratchet file, owner-only. Its directory,
// testdata/source_case, is part of the repository.
func writeRatchetList(t *testing.T, path, header string, lines []string) {
	t.Helper()
	body := header
	for _, line := range lines {
		body += line + "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkRatchet compares the lines the oracle found with the list in path
// (see compareRatchet); a sampled (-race) run only checks that what it found
// is listed.
func checkRatchet(t *testing.T, path string, got []string, describe func(line string) string) {
	t.Helper()
	unlisted, stale := compareRatchet(readRatchetList(t, path), got, racedetect.Enabled)
	for _, g := range unlisted {
		t.Errorf("%s does not list %q: %s", path, g, describe(g))
	}
	for _, w := range stale {
		t.Errorf("%s lists %q, which the oracle no longer finds: remove it (-update-source-case)", path, w)
	}
}

// compareRatchet compares the ratchet lines found by the oracle with the
// listed ones. A line is "word" or "word<TAB>kind,kind,...". On the full
// sweep (sampled false) the two must be equal: unlisted are the found lines
// not listed and stale the listed lines not found. A sampled run sees only
// some inputs, so it may find only some of a word's kinds: a found line is
// then listed when its word is listed with all of the found kinds, and no
// line is stale.
func compareRatchet(want, got []string, sampled bool) (unlisted, stale []string) {
	listed := map[string]bool{}
	byWord := map[string]string{}
	for _, w := range want {
		listed[w] = true
		word, _, _ := strings.Cut(w, "\t")
		byWord[word] = w
	}
	found := map[string]bool{}
	for _, g := range got {
		found[g] = true
		if listed[g] {
			continue
		}
		word, _, _ := strings.Cut(g, "\t")
		if w, ok := byWord[word]; ok && sampled && kindsSubset(g, w) {
			continue
		}
		unlisted = append(unlisted, g)
	}
	if sampled {
		return unlisted, nil
	}
	for _, w := range want {
		if !found[w] {
			stale = append(stale, w)
		}
	}
	return unlisted, stale
}

// kindsSubset reports whether the kinds of ratchet line got are among those
// of line want.
func kindsSubset(got, want string) bool {
	_, gk, _ := strings.Cut(got, "\t")
	_, wk, _ := strings.Cut(want, "\t")
	have := map[string]bool{}
	for _, k := range strings.Split(wk, ",") {
		have[k] = true
	}
	for _, k := range strings.Split(gk, ",") {
		if !have[k] {
			return false
		}
	}
	return true
}

func TestCompareRatchet(t *testing.T) {
	want := []string{"X\tadded,dropped", "Y\treordered", "DAY"}
	for _, c := range []struct {
		name            string
		got             []string
		sampled         bool
		unlisted, stale []string
	}{
		{name: "full sweep, equal", got: []string{"X\tadded,dropped", "Y\treordered", "DAY"}},
		{name: "full sweep, one kind of X missing", got: []string{"X\tadded", "Y\treordered", "DAY"},
			unlisted: []string{"X\tadded"}, stale: []string{"X\tadded,dropped"}},
		{name: "full sweep, word gone", got: []string{"X\tadded,dropped", "DAY"},
			stale: []string{"Y\treordered"}},
		{name: "full sweep, new word", got: []string{"X\tadded,dropped", "Y\treordered", "DAY", "Z"},
			unlisted: []string{"Z"}},
		{name: "sample sees a subset of kinds", got: []string{"X\tdropped", "DAY"}, sampled: true},
		{name: "sample sees every kind", got: []string{"X\tadded,dropped"}, sampled: true},
		{name: "sample sees an unlisted kind", got: []string{"X\tadded,reordered", "Y\treordered"}, sampled: true,
			unlisted: []string{"X\tadded,reordered"}},
		{name: "sample sees an unlisted word", got: []string{"Z\tadded"}, sampled: true,
			unlisted: []string{"Z\tadded"}},
	} {
		unlisted, stale := compareRatchet(want, c.got, c.sampled)
		if fmt.Sprint(unlisted) != fmt.Sprint(c.unlisted) || fmt.Sprint(stale) != fmt.Sprint(c.stale) {
			t.Errorf("%s: unlisted %q, stale %q; want %q, %q", c.name, unlisted, stale, c.unlisted, c.stale)
		}
	}
}
