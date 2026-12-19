// Copyright 2026 GoSQLX Contributors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

// detRandExt is a tiny deterministic splitmix64 generator for reproducible
// test-input generation. It is not used for anything security sensitive.
type detRandExt struct{ state uint64 }

func newDetRandExt(seed uint64) *detRandExt { return &detRandExt{state: seed} }

// Intn returns a deterministic value in [0, n). n must be positive.
func (r *detRandExt) Intn(n int) int {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z ^= z >> 31
	return int(z % uint64(n))
}
