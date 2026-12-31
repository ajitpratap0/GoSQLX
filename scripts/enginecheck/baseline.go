// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// outcome is the result of one translation. A higher value is worse: an error
// is better than wrong rows that nobody notices.
type outcome int

const (
	none outcome = iota // the target is the source
	same
	refused
	failed
	different
)

var outcomeNames = []string{"-", "same", "refused", "failed", "different"}

func (o outcome) String() string { return outcomeNames[o] }

type cell struct {
	outcome     outcome
	translation string
	got         rows
}

// result is a case with one cell for each target.
type result struct {
	testCase
	want  rows
	cells []cell
}

func (c testCase) key() string { return c.source + "\t" + c.sql }

// baseline maps a case key to its accepted outcomes, one for each target.
type baseline map[string][]outcome

const baselineNote = "# Accepted results of scripts/enginecheck. Written by `task engines:update`; explain each change in the PR.\n"

func baselineHeader() string {
	return "source\t" + strings.Join(targets, "\t") + "\tstatement\n"
}

func readBaseline(path string) (baseline, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the baseline file named by the developer
	if err != nil {
		return nil, err
	}
	body, ok := strings.CutPrefix(string(data), baselineNote+baselineHeader())
	if !ok {
		return nil, fmt.Errorf("%s: unexpected header", path)
	}
	b := baseline{}
	for line := range strings.Lines(body) {
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(f) != len(targets)+2 {
			return nil, fmt.Errorf("%s: %d fields, want %d: %s", path, len(f), len(targets)+2, line)
		}
		row := make([]outcome, len(targets))
		for i, name := range f[1 : len(f)-1] {
			n := slices.Index(outcomeNames, name)
			if n < 0 {
				return nil, fmt.Errorf("%s: unknown result %q: %s", path, name, line)
			}
			row[i] = outcome(n)
		}
		b[f[0]+"\t"+f[len(f)-1]] = row
	}
	return b, nil
}

func writeBaseline(path string, results []result) error {
	var sb strings.Builder
	sb.WriteString(baselineNote + baselineHeader())
	for _, r := range results {
		sb.WriteString(r.source)
		for _, c := range r.cells {
			sb.WriteString("\t" + c.outcome.String())
		}
		sb.WriteString("\t" + r.sql + "\n")
	}
	return os.WriteFile(path, []byte(sb.String()), 0o644) // #nosec G306 -- a file of this repository
}

// covers reports the cases without a baseline row and the rows without a case.
func (b baseline) covers(cases []testCase) error {
	var errs []error
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.key()] = true
		if b[c.key()] == nil {
			errs = append(errs, fmt.Errorf("not in baseline.tsv: %s: %s", c.source, c.sql))
		}
	}
	for k := range b {
		if !seen[k] {
			errs = append(errs, fmt.Errorf("in baseline.tsv without a case: %s", strings.Replace(k, "\t", ": ", 1)))
		}
	}
	if len(errs) > 0 {
		errs = append(errs, errors.New("run `task engines:update` after changing a case"))
	}
	return errors.Join(errs...)
}

// change is one translation whose result is not the baseline's.
type change struct {
	result
	target int
	before outcome
}

func (b baseline) compare(results []result) (worse, better []change) {
	for _, r := range results {
		before := b[r.key()]
		for i, c := range r.cells {
			switch ch := (change{result: r, target: i, before: before[i]}); {
			case c.outcome > before[i]:
				worse = append(worse, ch)
			case c.outcome < before[i]:
				better = append(better, ch)
			}
		}
	}
	return worse, better
}

func summary(results []result) string {
	n := make([]int, len(outcomeNames))
	total := 0
	for _, r := range results {
		for _, c := range r.cells {
			if c.outcome != none {
				n[c.outcome]++
				total++
			}
		}
	}
	return fmt.Sprintf("%d translations of %d statements: %d same, %d refused, %d failed, %d different.\n",
		total, len(results), n[same], n[refused], n[failed], n[different])
}

// maxDetails keeps the report below the size limit of a GitHub issue.
const maxDetails = 30

func markdown(results []result, worse, better []change) string {
	var sb strings.Builder
	sb.WriteString(summary(results))
	fmt.Fprintf(&sb, "\n**%d worse than the baseline, %d better.**\n", len(worse), len(better))
	for i, c := range worse {
		if i == maxDetails {
			fmt.Fprintf(&sb, "\n%d more results are worse.\n", len(worse)-i)
			break
		}
		cell := c.cells[c.target]
		fmt.Fprintf(&sb, "\n### %s to %s: %s, was %s\n\n", c.source, targets[c.target], cell.outcome, c.before)
		fmt.Fprintf(&sb, "```\nstatement:   %s\n", clip(c.sql))
		if cell.translation != "" {
			fmt.Fprintf(&sb, "translation: %s\n", clip(cell.translation))
		}
		fmt.Fprintf(&sb, "expected:    %s\ngot:         %s\n```\n", clip(c.want.String()), clip(cell.got.String()))
	}
	if len(better) > 0 {
		sb.WriteString("\nBetter than the baseline. Run `task engines:update` to record this:\n\n")
		for i, c := range better {
			if i == maxDetails {
				fmt.Fprintf(&sb, "- and %d more\n", len(better)-i)
				break
			}
			fmt.Fprintf(&sb, "- %s to %s: %s, was %s: `` %s ``\n", c.source, targets[c.target], c.cells[c.target].outcome, c.before, clip(c.sql))
		}
	}
	return sb.String()
}

func (r rows) String() string {
	if r.err != "" {
		return "error: " + r.err
	}
	lines := make([]string, len(r.cells))
	for i, row := range r.cells {
		lines[i] = strings.Join(row, ", ")
	}
	return fmt.Sprintf("%d rows: %s", len(r.cells), strings.Join(lines, " | "))
}

// clip shortens s to one line of at most 400 characters without a code fence.
func clip(s string) string {
	s = strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "```", "'''")
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}
