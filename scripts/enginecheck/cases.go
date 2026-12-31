// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// testCase is one statement of cases/<source>.txt.
type testCase struct {
	source string
	sql    string
	// expect is a PostgreSQL query with the rows that sql must return. It is
	// set for sources whose database this command does not run.
	expect string
	// check reads the result of a statement that writes. It runs as it is on
	// every database.
	check string
}

// job is what a database runs for one case: sql, then check if there is one.
type job struct{ sql, check string }

// oracle names the database that gives the correct rows.
func (c testCase) oracle() string {
	if c.expect != "" {
		return "postgresql"
	}
	return c.source
}

func (c testCase) original() job {
	if c.expect != "" {
		return job{sql: c.expect, check: c.check}
	}
	return job{sql: c.sql, check: c.check}
}

// ordered reports whether the order of the rows is part of the result.
func (c testCase) ordered() bool {
	if c.check != "" {
		return hasOrderBy(c.check)
	}
	return hasOrderBy(c.sql)
}

var orderBy = regexp.MustCompile(`(?i)^order\s+by\b`)

// hasOrderBy finds an ORDER BY outside parentheses and quotes.
func hasOrderBy(sql string) bool {
	depth, quote := 0, byte(0)
	for i := 0; i < len(sql); i++ {
		switch c := sql[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && (i == 0 || sql[i-1] == ' ' || sql[i-1] == ')') && orderBy.MatchString(sql[i:]):
			return true
		}
	}
	return false
}

// loadCases reads cases/<source>.txt: one statement on each line. A line that
// starts with "= " is the PostgreSQL query with the expected rows of the
// statement above it, "? " the query that reads what that statement wrote, and
// "-- " a comment. The files are not SQL scripts, so they are not named .sql.
func loadCases(dir string) ([]testCase, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no cases in %s", dir)
	}
	var cases []testCase
	seen := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- a case file of this repository
		if err != nil {
			return nil, err
		}
		source := strings.TrimSuffix(filepath.Base(file), ".txt")
		first := len(cases)
		for n, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			at := fmt.Sprintf("%s:%d", filepath.Base(file), n+1)
			expect, isExpect := strings.CutPrefix(line, "= ")
			check, isCheck := strings.CutPrefix(line, "? ")
			switch {
			case line == "" || strings.HasPrefix(line, "--"):
			case (isExpect || isCheck) && len(cases) == first:
				return nil, fmt.Errorf("%s: no statement above this line", at)
			case isExpect:
				cases[len(cases)-1].expect = expect
			case isCheck:
				cases[len(cases)-1].check = check
			case strings.Contains(line, "\t"):
				return nil, fmt.Errorf("%s: a statement can't contain a tab", at)
			case seen[source+"\t"+line]:
				return nil, fmt.Errorf("%s: this statement is already in the file", at)
			default:
				seen[source+"\t"+line] = true
				cases = append(cases, testCase{source: source, sql: line})
			}
		}
		for _, c := range cases[first:] {
			if c.expect == "" && !slices.Contains(targets, source) {
				return nil, fmt.Errorf("%s: %s is not run here, so this statement needs an expected query (= ): %s", filepath.Base(file), source, c.sql)
			}
		}
	}
	return cases, nil
}

// rows is what a database returned: rows of text cells, or an error.
type rows struct {
	cells [][]string
	err   string
}

// equalRows compares two results. Databases write the same value in different
// ways, so booleans equal 0 and 1, a date equals midnight of that day, and
// numbers that are not both integers need to agree in four digits (MySQL
// returns 1/3 as 0.3333).
func equalRows(a, b rows, ordered bool) bool {
	x, y := tidyRows(a.cells), tidyRows(b.cells)
	if !ordered {
		slices.SortFunc(x, compareRow)
		slices.SortFunc(y, compareRow)
	}
	return slices.EqualFunc(x, y, func(r, s []string) bool { return slices.EqualFunc(r, s, equalCell) })
}

func compareRow(r, s []string) int { return slices.CompareFunc(r, s, compareCell) }

// compareCell puts numbers in numeric order, so that values that differ only in
// their last digits take the same place in both results.
func compareCell(a, b string) int {
	x, okX := number(a)
	y, okY := number(b)
	switch {
	case okX && okY:
		return cmp.Compare(x, y)
	case okX:
		return -1
	case okY:
		return 1
	}
	return strings.Compare(a, b)
}

func equalCell(a, b string) bool {
	if a == b {
		return true
	}
	x, okX := number(a)
	y, okY := number(b)
	if !okX || !okY || isInteger(a) && isInteger(b) {
		return false
	}
	return abs(x-y) <= 5e-4*max(abs(x), abs(y))
}

func abs(x float64) float64 { return max(x, -x) }

var (
	numberText = regexp.MustCompile(`^-?\d+(\.\d+)?([eE][+-]?\d+)?$`)
	midnight   = regexp.MustCompile(`^(\d{4}-\d\d-\d\d) 00:00:00(\.0+)?$`)
	zeroMicros = regexp.MustCompile(`(:\d\d)\.0+$`)
)

func number(s string) (float64, bool) {
	if !numberText.MatchString(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil || errors.Is(err, strconv.ErrRange)
}

func isInteger(s string) bool { return !strings.ContainsAny(s, ".eE") }

func tidyRows(in [][]string) [][]string {
	out := make([][]string, len(in))
	for i, row := range in {
		out[i] = make([]string, len(row))
		for j, c := range row {
			out[i][j] = tidyCell(c)
		}
	}
	return out
}

func tidyCell(c string) string {
	switch c {
	case "t", "true":
		return "1"
	case "f", "false":
		return "0"
	case `\N`:
		return "NULL"
	}
	c = midnight.ReplaceAllString(c, "$1")
	return zeroMicros.ReplaceAllString(c, "$1")
}
