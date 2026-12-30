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

package output

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Validation and parse error JSON carry the structured line and column.
func TestJSONErrorsCarryPosition(t *testing.T) {
	_, perr := parser.ParseWithDialect("SELECT 1;\nSELECT * FROM t WHERE n = 'bob;", keywords.DialectMySQL)
	if perr == nil {
		t.Fatal("expected a tokenization error")
	}

	t.Run("validate", func(t *testing.T) {
		res := &ValidationResult{TotalFiles: 1, InvalidFiles: 1, Files: []FileValidationResult{{Path: "a.sql", Error: perr}}}
		data, err := FormatValidationJSON(res, []string{"a.sql"}, false)
		if err != nil {
			t.Fatal(err)
		}
		var out JSONValidationOutput
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Errors) != 1 || out.Errors[0].Position == nil {
			t.Fatalf("no position in %s", data)
		}
		if got := *out.Errors[0].Position; got.Line != 2 || got.Column != 27 {
			t.Errorf("position = %+v, want 2:27", got)
		}
	})

	t.Run("parse", func(t *testing.T) {
		data, err := FormatParseErrorJSON(perr, "q")
		if err != nil {
			t.Fatal(err)
		}
		var out JSONParseOutput
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		if out.Error == nil || out.Error.Position == nil || out.Error.Position.Line != 2 {
			t.Fatalf("no position in %s", data)
		}
	})

	t.Run("no position for plain errors", func(t *testing.T) {
		if p := errorPosition(errors.New("boom")); p != nil {
			t.Errorf("position = %+v, want nil", p)
		}
	})
}

// The CLI wraps parser errors with the file and phase; the code must survive.
func TestJSONErrorsCarryCodeWhenWrapped(t *testing.T) {
	_, perr := parser.ParseWithDialect("SELECT * FROM", keywords.DialectPostgreSQL)
	if perr == nil {
		t.Fatal("expected a parse error")
	}
	// The wording says tokenization; the code decides the type.
	wrapped := fmt.Errorf("tokenization or parse failure: %w", perr)

	data, err := FormatValidationJSON(&ValidationResult{TotalFiles: 1, InvalidFiles: 1,
		Files: []FileValidationResult{{Path: "a.sql", Error: wrapped}}}, []string{"a.sql"}, false)
	if err != nil {
		t.Fatal(err)
	}
	var out JSONValidationOutput
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Errors) != 1 || !strings.HasPrefix(out.Errors[0].Code, "E2") || out.Errors[0].Type != "parsing" {
		t.Errorf("validate errors = %+v, want an E2 code and type parsing", out.Errors)
	}

	data, err = FormatParseErrorJSON(wrapped, "q")
	if err != nil {
		t.Fatal(err)
	}
	var parsed JSONParseOutput
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Error == nil || !strings.HasPrefix(parsed.Error.Code, "E2") || parsed.Error.Type != "parsing" {
		t.Errorf("parse error = %+v, want an E2 code and type parsing", parsed.Error)
	}
}
