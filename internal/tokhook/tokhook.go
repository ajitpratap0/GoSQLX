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

// Package tokhook holds tokenizer settings that exist only for other
// packages of this module and are not part of the public tokenizer API.
package tokhook

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// SetLegacyBigQueryLexing makes a *tokenizer.Tokenizer (passed as tkz) with
// the BigQuery dialect lex "..." as a quoted name, treat # as an ordinary
// character, read r'..' and b'..' as a word followed by a string, and take ?
// as an operator and backslashes in triple-quoted strings literally, as it
// did before it read BigQuery's own grammar. pkg/fingerprint uses it to keep
// the values of stored fingerprints. It is installed by pkg/sql/tokenizer;
// the setting has no effect on other dialects and is cleared when the
// tokenizer returns to the pool.
var SetLegacyBigQueryLexing func(tkz any, on bool)

// WordType returns the type of the token an ASCII word of letters, digits
// and '_' that starts with a letter or '_' lexes as when read alone:
// its keyword type, or models.TokenTypeIdentifier (case is ignored).
// pkg/formatter uses it to check, without tokenizing, that a delimited name
// the renderer writes bare is still a name. It is installed by
// pkg/sql/tokenizer and does not allocate.
var WordType func(word string) models.TokenType
