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

package tokenizer

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// readClickHouseHexFloat reads a hexadecimal fraction and/or a binary
// exponent after the integral digits. The caller has screened for . or P.
func (t *Tokenizer) readClickHouseHexFloat(out *models.Token, start int) error {
	if t.input[t.pos.Index] == '.' {
		t.pos.Index++
		t.pos.Column++
		t.readNumericDigits(16, true)
	}
	if t.pos.Index >= len(t.input) || t.input[t.pos.Index]|0x20 != 'p' {
		return t.finishNumber(out, start, false)
	}
	t.pos.Index++
	t.pos.Column++
	if t.pos.Index < len(t.input) && (t.input[t.pos.Index] == '+' || t.input[t.pos.Index] == '-') {
		t.pos.Index++
		t.pos.Column++
	}
	exponent := t.pos.Index
	t.readNumericDigits(10, true)
	if exponent == t.pos.Index {
		return t.invalidNumeric(out, start)
	}
	return t.finishNumber(out, start, false)
}
