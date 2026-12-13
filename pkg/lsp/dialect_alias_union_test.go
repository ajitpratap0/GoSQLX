// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package lsp

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/dialectnames"
)

// Every dialect name some entry point accepted before the resolvers were
// unified is accepted in initializationOptions without a warning and
// resolves to the same canonical dialect.
func TestDialectAliasUnion(t *testing.T) {
	for _, n := range dialectnames.Accepted {
		d, err := dialectFromInitOptions(map[string]any{"dialect": n.Name})
		if err != nil || string(d) != n.Canonical {
			t.Errorf("dialectFromInitOptions(%q) = %q, %v; want %q", n.Name, d, err, n.Canonical)
		}
	}
}
