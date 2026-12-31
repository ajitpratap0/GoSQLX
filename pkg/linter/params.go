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

import "fmt"

// Configurable is implemented by rules that take parameters from the params of
// their entry in .gosqlx.yml, such as max_length for L005.
type Configurable interface {
	Rule
	// ParamNames lists the parameters the rule reads.
	ParamNames() []string
	// WithParams returns a copy of the rule with params applied; a parameter
	// that is absent keeps its value, and names not in ParamNames are ignored.
	// It returns an error when a value is not usable. WithParams must not
	// modify the receiver: rule instances are shared.
	WithParams(params map[string]any) (Rule, error)
}

// IntParam sets *dst to the integer parameter name, which must be at least 1.
// It leaves *dst alone when params has no such name.
func IntParam(params map[string]any, name string, dst *int) error {
	v, ok := params[name]
	if !ok {
		return nil
	}
	n, isInt := v.(int)
	if !isInt || n < 1 {
		return fmt.Errorf("%s must be a whole number of at least 1, got %v", name, v)
	}
	*dst = n
	return nil
}

// EnumParam sets *dst to the text parameter name, which must be one of allowed.
// It leaves *dst alone when params has no such name.
func EnumParam[T ~string](params map[string]any, name string, dst *T, allowed ...T) error {
	v, ok := params[name]
	if !ok {
		return nil
	}
	s, _ := v.(string)
	for _, a := range allowed {
		if s == string(a) {
			*dst = a
			return nil
		}
	}
	return fmt.Errorf("%s must be one of %v, got %v", name, allowed, v)
}
