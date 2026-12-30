// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package workload groups observed SQL locally. Counts are per query shape,
// never an assertion that two queries are equivalent. Protect manifests as
// sensitive metadata: a known query can be matched to its fingerprint.
package workload

import (
	"errors"
	"math"
	"sort"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Manifest stores only versioned digests, their counts and the SQL dialect.
// A writer must serialize Add calls. Concurrent read-only Rank calls are safe.
type Manifest struct {
	Dialect string            `json:"dialect"`
	Version int               `json:"version"`
	Counts  map[string]uint64 `json:"counts"`
}

// New chooses v2 grouping by default or v3 when fold is true.
func New(dialect string, fold bool) (*Manifest, error) {
	d, err := keywords.ResolveDialect(dialect)
	if err != nil || d == "" {
		return nil, errors.New("workload requires an explicit supported dialect")
	}
	version := fingerprint.Version
	if fold {
		version = fingerprint.VersionFolded
	}
	return &Manifest{Dialect: string(d), Version: version, Counts: make(map[string]uint64)}, nil
}

func (m *Manifest) options() (fingerprint.Options, error) {
	if m == nil || m.Counts == nil || !keywords.IsValidDialect(m.Dialect) || m.Dialect == "" {
		return fingerprint.Options{}, errors.New("invalid workload manifest")
	}
	o := fingerprint.Options{Dialect: keywords.SQLDialect(m.Dialect)}
	switch m.Version {
	case fingerprint.Version:
		o.Mode = fingerprint.ModeTokens
	case fingerprint.VersionFolded:
		o.Mode = fingerprint.ModeFolded
	default:
		return o, errors.New("unsupported fingerprint version")
	}
	return o, nil
}

// Validate checks an externally supplied manifest before use.
func (m *Manifest) Validate() error {
	if _, err := m.options(); err != nil {
		return err
	}
	for k, n := range m.Counts {
		if n == 0 || fingerprint.VersionOf(k) != m.Version {
			return errors.New("invalid workload digest or count")
		}
	}
	return nil
}

// Add records executions of a single query template. It does not retain SQL
// or return tokenizer errors containing the input.
func (m *Manifest) Add(query string, count uint64) error {
	o, err := m.options()
	if err != nil {
		return err
	}
	key, err := fingerprint.FingerprintWithOptions(query, o)
	if err != nil {
		return errors.New("cannot fingerprint workload statement")
	}
	if count == 0 || math.MaxUint64-m.Counts[key] < count {
		return errors.New("invalid or overflowing execution count")
	}
	m.Counts[key] += count
	return nil
}

// Usage links a caller-provided ID to a uniquely attributable observed count.
type Usage struct {
	ID    string `json:"id"`
	Count uint64 `json:"count"`
	State string `json:"state"`
}

// Rank orders candidates by decreasing observed frequency, breaking ties by
// ID. A digest shared by multiple candidates cannot be assigned to any one.
func (m *Manifest) Rank(candidates map[string]string) ([]Usage, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	o, err := m.options()
	if err != nil {
		return nil, err
	}
	keys := make(map[string]string, len(candidates))
	multiplicity := make(map[string]int)
	for id, query := range candidates {
		k, e := fingerprint.FingerprintWithOptions(query, o)
		if e != nil {
			continue
		}
		keys[id] = k
		multiplicity[k]++
	}
	out := make([]Usage, 0, len(candidates))
	for id := range candidates {
		v := Usage{ID: id}
		k, ok := keys[id]
		switch {
		case !ok:
			v.State = "unavailable"
		case m.Counts[k] == 0:
			v.State = "unmatched"
		case multiplicity[k] > 1:
			v.State = "ambiguous"
		default:
			v.State = "matched"
			v.Count = m.Counts[k]
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].ID < out[j].ID
		}
		return out[i].Count > out[j].Count
	})
	return out, nil
}
