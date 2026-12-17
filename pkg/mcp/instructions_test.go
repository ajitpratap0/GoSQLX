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

package mcp

import (
	"strings"
	"testing"

	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestServerInstructionsListEveryDialect keeps the initialize instructions in
// step with the dialect enum: every canonical name and alias is named, and the
// text says which tools take a dialect.
func TestServerInstructionsListEveryDialect(t *testing.T) {
	for _, name := range append(sqlkeywords.DialectNames(), sqlkeywords.DialectAliases()...) {
		if !strings.Contains(serverInstructions, name) {
			t.Errorf("server instructions do not mention dialect %q", name)
		}
	}
	if !strings.Contains(serverInstructions, "Every tool except security_scan takes an optional dialect") {
		t.Error("server instructions do not say which tools take a dialect")
	}
}
