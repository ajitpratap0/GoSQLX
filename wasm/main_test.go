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

//go:build js && wasm

package main

import (
	"encoding/json"
	"strings"
	"syscall/js"
	"testing"
)

// A non-string SQL argument must produce an error result, never be coerced to
// text such as "<number: 5>" and parsed.
func TestSQLArgumentMustBeString(t *testing.T) {
	exports := map[string]func(js.Value, []js.Value) any{
		"parse": parse, "format": format, "lint": lint, "validate": validate,
		"analyze": analyze, "highlight": highlight,
	}
	bad := map[string]js.Value{
		"number":    js.ValueOf(5),
		"null":      js.Null(),
		"undefined": js.Undefined(),
		"boolean":   js.ValueOf(true),
		"object":    js.ValueOf(map[string]any{"a": 1}),
	}
	for name, fn := range exports {
		for kind, arg := range bad {
			t.Run(name+"/"+kind, func(t *testing.T) {
				raw, ok := fn(js.Null(), []js.Value{arg}).(string)
				if !ok {
					t.Fatalf("result is not a string")
				}
				var out map[string]any
				if err := json.Unmarshal([]byte(raw), &out); err != nil {
					t.Fatalf("result is not JSON: %v: %s", err, raw)
				}
				msg, _ := out["error"].(string)
				if !strings.Contains(msg, "SQL must be a string") {
					t.Errorf("error = %q, want a 'SQL must be a string' error (result %s)", msg, raw)
				}
				if strings.Contains(raw, "<number") || strings.Contains(raw, "<null") {
					t.Errorf("argument was coerced to text: %s", raw)
				}
			})
		}
	}
}

func TestStringSQLStillWorks(t *testing.T) {
	raw, _ := validate(js.Null(), []js.Value{js.ValueOf("SELECT 1")}).(string)
	if strings.Contains(raw, "error") && !strings.Contains(raw, `"valid":true`) {
		t.Errorf("validate(SELECT 1) = %s", raw)
	}
}
