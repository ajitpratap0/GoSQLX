// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"errors"
	"fmt"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Mode selects the normalization algorithm.
type Mode uint8

const (
	// ModeTokens is the default token-stream normal form, with version-2 fingerprints.
	ModeTokens Mode = iota
	// ModeLegacy selects the v1.17 parse-and-format normal form and unprefixed fingerprints.
	ModeLegacy
	// ModeFolded is ModeTokens with bind parameters and signed numbers folded,
	// producing version-3 fingerprints. It is opt-in: every bind-parameter
	// style ($1, :name, @p, %s, ...) normalizes to ?, and a sign written
	// directly before a numeric literal is dropped, so x = -1 groups with
	// x = 1. A query without either has the ModeTokens normal form.
	ModeFolded
)

// Options selects the normalization algorithm and SQL dialect.
type Options struct {
	Mode Mode
	// Dialect defaults to PostgreSQL when empty, matching v1.17.
	Dialect keywords.SQLDialect
}

// Version is the normal-form version produced by ModeTokens.
const Version = 2

// VersionPrefix prefixes every ModeTokens fingerprint.
const VersionPrefix = "v2:"

// VersionFolded is the normal-form version produced by ModeFolded. It is a
// separate grouping key next to version 2, not its successor: the default
// stays version 2.
const VersionFolded = 3

// VersionFoldedPrefix prefixes every ModeFolded fingerprint.
const VersionFoldedPrefix = "v3:"

// ErrEmpty means that no SQL statement token remains after tokenization.
var ErrEmpty = errors.New("fingerprint: no SQL statement")

// normalize checks o and returns it with the dialect name resolved by
// keywords.ResolveDialect (any casing, plus the pg/mssql/... aliases), so an
// alias fingerprints exactly like its canonical dialect.
func (o Options) normalize() (Options, error) {
	if o.Mode != ModeTokens && o.Mode != ModeLegacy && o.Mode != ModeFolded {
		return o, fmt.Errorf("fingerprint: unknown mode %d", o.Mode)
	}
	d, err := keywords.ResolveDialect(string(o.Dialect))
	if err != nil {
		return o, fmt.Errorf("fingerprint: unsupported dialect %q", o.Dialect)
	}
	o.Dialect = d
	return o, nil
}

// VersionOf reports 2 for a valid version-2 fingerprint, 3 for a valid
// version-3 (ModeFolded) fingerprint, 1 for a valid unprefixed legacy
// fingerprint, and 0 otherwise. Hexadecimal must be lowercase.
func VersionOf(fp string) int {
	version := 1
	if len(fp) == len(VersionPrefix)+64 && fp[:len(VersionPrefix)] == VersionPrefix {
		version = Version
		fp = fp[len(VersionPrefix):]
	} else if len(fp) == len(VersionFoldedPrefix)+64 && fp[:len(VersionFoldedPrefix)] == VersionFoldedPrefix {
		version = VersionFolded
		fp = fp[len(VersionFoldedPrefix):]
	}
	if len(fp) != 64 {
		return 0
	}
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return 0
		}
	}
	return version
}
