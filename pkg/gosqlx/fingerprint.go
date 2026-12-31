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

//go:build !(gosqlx_npm && js && wasm)

package gosqlx

import (
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Normalize returns the version-2 token-stream normal form of sql. It redacts
// data literals to "?", canonicalizes keywords and aliases, and collapses
// repeated normalized IN-list elements and VALUES rows. Type modifiers,
// string aliases and predicate constants such as IS TRUE are preserved.
// Keyword name parts adjacent to a dot retain their case, including ASC.
// Existing parameter placeholders ($1, ?, :name) are preserved unless
// WithFingerprintFolding is passed.
//
// Pass WithDialect to tokenize with a dialect's quoting and escape rules
// (MySQL backticks and double-quoted strings, SQL Server brackets, Snowflake
// backslash escapes), and WithFingerprintFolding to fold bind parameters and
// signed numbers. Other options are ignored.
//
// Normalize reports tokenization errors and empty input, but does not validate
// SQL syntax. Call Validate first when syntax validation is required. For the
// v1.17 parse-and-format output or dialect selection, import
// pkg/fingerprint and use fingerprint.NormalizeWithOptions.
//
// Example:
//
//	norm, err := gosqlx.Normalize("SELECT * FROM users WHERE id = 42")
//	// norm == "SELECT * FROM users WHERE id = ?"
func Normalize(sql string, opts ...Option) (string, error) {
	fo := fingerprintOptions(opts)
	if fo == (fingerprint.Options{}) {
		return fingerprint.Normalize(sql)
	}
	return fingerprint.NormalizeWithOptions(sql, fo)
}

// fingerprintOptions extracts the dialect that WithDialect selected and the
// mode that WithFingerprintFolding selected. Other options do not affect
// normalization.
func fingerprintOptions(opts []Option) fingerprint.Options {
	var o parseOptions
	for _, apply := range opts {
		if apply != nil {
			apply(&o)
		}
	}
	fo := fingerprint.Options{Dialect: keywords.SQLDialect(o.dialect)}
	if o.fold {
		fo.Mode = fingerprint.ModeFolded
	}
	return fo
}

// Fingerprint returns "v2:" followed by the 64-character lowercase SHA-256 hex
// digest of the version-2 normal form (67 bytes total). Queries that differ
// only in redacted data literals produce the same fingerprint, making this
// suitable for query deduplication, caching, and slow-query grouping.
//
// Fingerprint does not validate SQL syntax; call Validate first if needed.
// To reproduce unprefixed v1.17 fingerprints, use
// fingerprint.FingerprintWithOptions with fingerprint.Options{Mode:
// fingerprint.ModeLegacy}. Use fingerprint.VersionOf to distinguish versions;
// recompute stored fingerprints or key on both versions during migration.
//
// Example:
//
//	fp1, _ := gosqlx.Fingerprint("SELECT * FROM users WHERE id = 1")
//	fp2, _ := gosqlx.Fingerprint("SELECT * FROM users WHERE id = 999")
//	// fp1 == fp2
//
// Pass WithDialect to select the dialect, as for Normalize. With
// WithFingerprintFolding the result is a "v3:" fingerprint of the folded
// normal form (fingerprint.ModeFolded).
func Fingerprint(sql string, opts ...Option) (string, error) {
	fo := fingerprintOptions(opts)
	if fo == (fingerprint.Options{}) {
		return fingerprint.Fingerprint(sql)
	}
	return fingerprint.FingerprintWithOptions(sql, fo)
}
