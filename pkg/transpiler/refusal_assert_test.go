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
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// wantRefusal transpiles sql and reports anything but a table refusal: an
// *UnsupportedConstructError for target to, raised before any output was
// rendered (Output false), whose Construct contains name. It returns the
// refusal, or nil after reporting the mismatch, so callers can check more
// of it (the position, the hint).
func wantRefusal(t *testing.T, sql string, from, to keywords.SQLDialect, name string) *UnsupportedConstructError {
	t.Helper()
	out, err := Transpile(sql, from, to)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) {
		t.Errorf("%s -> %s %q: got %q, %v; want *UnsupportedConstructError", from, to, sql, out, err)
		return nil
	}
	if uc.Output || !strings.Contains(uc.Construct, name) || uc.Target != to {
		t.Errorf("%s -> %s %q: construct %q (output %v) target %s; want a table refusal naming %q",
			from, to, sql, uc.Construct, uc.Output, uc.Target, name)
		return nil
	}
	return uc
}

// wantTranspiled reports a transpile of sql that fails or differs from want.
func wantTranspiled(t *testing.T, sql string, from, to keywords.SQLDialect, want string) {
	t.Helper()
	if got, err := Transpile(sql, from, to); err != nil || got != want {
		t.Errorf("%s -> %s %q: got %q, %v; want %q", from, to, sql, got, err, want)
	}
}
