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

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// populationAggregatesNeeded reports whether sql, a MySQL or MariaDB source,
// may call STD, STDDEV or VARIANCE and the target reads those names
// differently (see populationAggregates).
func populationAggregatesNeeded(sql string, from, to keywords.SQLDialect, prefilter bool) bool {
	return mysqlFamily(from) && pgFamily(to) &&
		(!prefilter || containsFold(sql, "std") || containsFold(sql, "variance"))
}

// populationAggregates renames the MySQL and MariaDB aggregates STD, STDDEV
// and VARIANCE for PostgreSQL and Redshift. In MySQL and MariaDB they compute
// the population value. STDDEV and VARIANCE are the sample functions
// STDDEV_SAMP and VAR_SAMP in PostgreSQL and Redshift, which have no STD:
//
//	STD(x), STDDEV(x)  STDDEV_POP(x)
//	VARIANCE(x)        VAR_POP(x)
//
// Only the name changes, so an OVER clause stays. A call that may be a stored
// function is left as written: a qualified or delimited name, an argument
// count other than one, or anything between the name and its parenthesis.
// STD (x) is the aggregate only under the IGNORE_SPACE SQL mode, which ANSI
// mode includes and the statement does not show.
//
// The tree records neither the space nor the delimiters of a name that reads
// the same without them, such as `stddev`, so the call is looked up in sql.
// This must run before any rule replaces calls, while their positions are
// those of the source.
func populationAggregates(stmt ast.Statement, sql string) {
	if stmt == nil {
		return
	}
	var lines []int // offset of each line of sql, filled on first use
	ast.Inspect(stmt, func(n ast.Node) bool {
		f, ok := n.(*ast.FunctionCall)
		if !ok || f == nil || len(f.Arguments) != 1 {
			return true
		}
		name := populationAggregateName(f.Name)
		if name == "" {
			return true
		}
		if lines == nil {
			lines = lineOffsets(sql)
		}
		if l := f.Pos.Line; l >= 1 && l <= len(lines) && f.Pos.Column >= 1 {
			if off := lines[l-1] + f.Pos.Column - 1; off <= len(sql) && startsCall(sql[off:], f.Name) {
				f.Name = name
			}
		}
		return true
	})
}

// populationAggregateName returns the standard name of a MySQL aggregate that
// computes a population value under a name other engines give to the sample
// value, or "".
func populationAggregateName(name string) string {
	switch {
	case strings.EqualFold(name, "STD"), strings.EqualFold(name, "STDDEV"):
		return "STDDEV_POP"
	case strings.EqualFold(name, "VARIANCE"):
		return "VAR_POP"
	}
	return ""
}

// startsCall reports whether s starts with name, ignoring case, directly
// followed by an opening parenthesis.
func startsCall(s, name string) bool {
	return len(s) > len(name) && s[len(name)] == '(' && strings.EqualFold(s[:len(name)], name)
}

// lineOffsets returns the byte offset of each line of sql, as the tokenizer
// counts them: line 1 starts after a UTF-8 byte order mark.
func lineOffsets(sql string) []int {
	start := 0
	if strings.HasPrefix(sql, "\uFEFF") {
		start = len("\uFEFF")
	}
	lines := []int{start}
	for i := start; i < len(sql); i++ {
		if sql[i] == '\n' {
			lines = append(lines, i+1)
		}
	}
	return lines
}
