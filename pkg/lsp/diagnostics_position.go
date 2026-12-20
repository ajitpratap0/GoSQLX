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

package lsp

import (
	stderrors "errors"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// wrappedErrorPosition returns the 0-based position of the *parser.ParseError
// or *errors.Error inside an error that gosqlx wrapped with ErrSyntax or
// ErrTokenize (as ParseWithRecovery and parseWithRecoveryForDialect do), so
// diagnostics need not run the position regexes over the message.
//
// errMsg must be err.Error(). ok is true only when the message is
// "<sentinel>: <structured error text>" and that text opens with exactly the
// position the struct holds ("parse error at line L, column C" or
// "Error CODE at line L, column C:" with the struct's own L and C): the first
// match of lineColPattern is then that L and C, so the result equals what
// extractPositionFromError would return. Any other shape, including a message
// whose numbers differ from the struct fields, reports false and the caller
// falls back to the regexes.
func wrappedErrorPosition(err error, errMsg string) (line, char int, ok bool) {
	text, wrapped := "", false
	for _, prefix := range wrappedErrorPrefixes {
		if text, wrapped = strings.CutPrefix(errMsg, prefix); wrapped {
			break
		}
	}
	if !wrapped {
		return 0, 0, false
	}

	var pe *parser.ParseError
	if stderrors.As(err, &pe) {
		// ParseError formats its position only when Line > 0.
		if pe.Line <= 0 || !hasPositionHead(text, "parse error at line ", pe.Line, pe.Column) {
			return 0, 0, false
		}
		return pe.Line - 1, max(pe.Column-1, 0), true
	}
	var se *errors.Error
	if stderrors.As(err, &se) {
		// A negative line or column formats as "-N", which lineColPattern
		// does not read; leave those to the regexes.
		loc := se.Location
		if loc.Line < 0 || loc.Column < 0 || !hasPositionHead(text, "Error "+string(se.Code)+" at line ", loc.Line, loc.Column) {
			return 0, 0, false
		}
		return max(loc.Line-1, 0), max(loc.Column-1, 0), true
	}
	return 0, 0, false
}

// hasPositionHead reports whether text starts with head followed by
// "<line>, column <col>" and then a non-digit (or the end), i.e. the digits
// in the text are exactly line and col.
func hasPositionHead(text, head string, line, col int) bool {
	var buf [48]byte
	b := strconv.AppendInt(buf[:0], int64(line), 10)
	b = append(b, ", column "...)
	b = strconv.AppendInt(b, int64(col), 10)
	rest, ok := strings.CutPrefix(text, head)
	if !ok {
		return false
	}
	rest, ok = strings.CutPrefix(rest, string(b))
	if !ok {
		return false
	}
	return rest == "" || rest[0] < '0' || rest[0] > '9'
}

// wrappedErrorPrefixes are the message prefixes of errors gosqlx wraps with
// its ErrSyntax and ErrTokenize sentinels ("%w: %w").
var wrappedErrorPrefixes = [...]string{gosqlx.ErrSyntax.Error() + ": ", gosqlx.ErrTokenize.Error() + ": "}
