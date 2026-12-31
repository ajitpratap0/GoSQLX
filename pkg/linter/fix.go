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

package linter

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
)

// LineFixer is implemented by rules whose Fix corrects every line of the
// content rather than only the reported ones. Linter.Fix calls FixLines so that
// lines silenced by a comment keep their text.
type LineFixer interface {
	Rule
	// FixLines is Fix restricted to the 1-based lines include accepts. It must
	// not add or remove lines.
	FixLines(content string, include func(line int) bool) (string, error)
}

// unwrap returns the rule inside wrappers, such as the one that overrides a
// severity, which provide Unwrap. Optional interfaces are looked up on it.
func unwrap(rule Rule) Rule {
	for {
		w, ok := rule.(interface{ Unwrap() Rule })
		if !ok {
			return rule
		}
		rule = w.Unwrap()
	}
}

// Fix returns sql with the findings of every rule that supports auto-fix
// corrected. Findings silenced by a comment are left as they are.
//
// Each rule checks the text the previous one produced, so it fixes by current
// positions, and a rule with nothing to report changes nothing. When a rule
// fails, its change is dropped, the others still apply, and the error is
// returned with the resulting text.
func (l *Linter) Fix(sql string) (string, error) { return l.FixAccepted(sql, nil) }

// FixAccepted is Fix for a caller that cannot take every correction. accept
// is given the whole text after a correction and reports whether to keep it.
// When it refuses the corrections of a rule together, they are tried one by
// one, and those it refuses are left out. A nil accept keeps everything.
func (l *Linter) FixAccepted(sql string, accept func(fixed string) bool) (string, error) {
	var errs []error
	for _, rule := range l.rules {
		if !rule.CanAutoFix() {
			continue
		}
		one := Linter{rules: []Rule{rule}, dialect: l.dialect, host: l.host}
		result, silenced := one.lint(sql, "")
		if result.Error != nil {
			errs = append(errs, result.Error)
			continue
		}
		fixable := result.Violations[:0]
		for _, v := range result.Violations {
			if v.CanAutoFix {
				fixable = append(fixable, v)
			}
		}
		if len(fixable) == 0 {
			continue
		}
		lines, byLine := unwrap(rule).(LineFixer)
		// fix corrects findings, or all of them on one line for a LineFixer.
		fix := func(sql string, findings []Violation, only int) (string, error) {
			if !byLine {
				return rule.Fix(sql, findings)
			}
			return lines.FixLines(sql, func(line int) bool {
				return (only == 0 || line == only) && !silenced.covers(rule.ID(), line)
			})
		}
		fixed, err := fix(sql, fixable, 0)
		if err == nil && accept != nil && fixed != sql && !accept(fixed) {
			fixed = sql
			// From the last to the first, so that the positions of the others
			// stay right.
			slices.SortStableFunc(fixable, func(a, b Violation) int {
				return cmp.Or(cmp.Compare(b.Location.Line, a.Location.Line), cmp.Compare(b.Location.Column, a.Location.Column))
			})
			for i := range fixable {
				if one, e := fix(fixed, fixable[i:i+1], fixable[i].Location.Line); e == nil && accept(one) {
					fixed = one
				}
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %s could not fix: %w", rule.ID(), err))
			continue
		}
		sql = fixed
	}
	return sql, errors.Join(errs...)
}
