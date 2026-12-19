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

package main

import (
	"errors"
	"io/fs"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"testing"
)

// fakeEnv is a lookupEnv over a fixed map.
func fakeEnv(vars map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := vars[key]
		return v, ok
	}
}

// fakeCgroup is a readFile that serves content for cgroupMemoryMax and
// fs.ErrNotExist for every other path. content nil means the file is absent.
func fakeCgroup(t *testing.T, content *string) func(string) ([]byte, error) {
	t.Helper()
	return func(path string) ([]byte, error) {
		if path != cgroupMemoryMax {
			t.Errorf("read %q, want only %q", path, cgroupMemoryMax)
			return nil, fs.ErrNotExist
		}
		if content == nil {
			return nil, fs.ErrNotExist
		}
		return []byte(*content), nil
	}
}

func ptr(s string) *string { return &s }

func TestPlanGCTuning(t *testing.T) {
	const gib = int64(1) << 30
	tests := []struct {
		name   string
		env    map[string]string
		cgroup *string
		want   gcTuning
	}{
		{
			name: "nothing set, no cgroup: GOGC only",
			want: gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "nothing set, cgroup limit: GOGC and 85% of the limit",
			cgroup: ptr("1073741824\n"),
			want:   gcTuning{gcPercent: serverGCPercent, memoryLimit: gib / 100 * 85},
		},
		{
			name:   "cgroup without a limit",
			cgroup: ptr("max\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "GOGC set by the operator wins",
			env:    map[string]string{"GOGC": "100"},
			cgroup: ptr("1073741824\n"),
			want:   gcTuning{memoryLimit: gib / 100 * 85},
		},
		{
			name: "GOGC=off is the operator's choice",
			env:  map[string]string{"GOGC": "off"},
			want: gcTuning{},
		},
		{
			name: "invalid GOGC is still left to the runtime",
			env:  map[string]string{"GOGC": "fast"},
			want: gcTuning{},
		},
		{
			name: "empty GOGC counts as unset",
			env:  map[string]string{"GOGC": " "},
			want: gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "GOMEMLIMIT set by the operator wins over the cgroup",
			env:    map[string]string{"GOMEMLIMIT": "256MiB"},
			cgroup: ptr("1073741824\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "both set: nothing to do",
			env:    map[string]string{"GOGC": "200", "GOMEMLIMIT": "1GiB"},
			cgroup: ptr("1073741824\n"),
			want:   gcTuning{},
		},
		{
			name:   "empty GOMEMLIMIT counts as unset",
			env:    map[string]string{"GOMEMLIMIT": ""},
			cgroup: ptr("536870912"),
			want:   gcTuning{gcPercent: serverGCPercent, memoryLimit: 536870912 / 100 * 85},
		},
		{
			name:   "non-numeric cgroup content",
			cgroup: ptr("lots\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "negative cgroup content",
			cgroup: ptr("-1\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "zero cgroup limit",
			cgroup: ptr("0\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "limit too small to scale",
			cgroup: ptr("99\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "out-of-range cgroup content",
			cgroup: ptr("99999999999999999999\n"),
			want:   gcTuning{gcPercent: serverGCPercent},
		},
		{
			name:   "largest limit does not overflow",
			cgroup: ptr("9223372036854775807"),
			want:   gcTuning{gcPercent: serverGCPercent, memoryLimit: math.MaxInt64 / 100 * 85},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := planGCTuning(fakeEnv(tt.env), fakeCgroup(t, tt.cgroup))
			if got != tt.want {
				t.Errorf("planGCTuning = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPlanGCTuning_UnreadableCgroup(t *testing.T) {
	readErr := func(string) ([]byte, error) { return nil, errors.New("permission denied") }
	got := planGCTuning(fakeEnv(nil), readErr)
	if want := (gcTuning{gcPercent: serverGCPercent}); got != want {
		t.Errorf("planGCTuning = %+v, want %+v", got, want)
	}
}

// TestPlanGCTuning_SkipsCgroupWhenLimitSet checks that an operator-set
// GOMEMLIMIT means the cgroup file is not consulted at all.
func TestPlanGCTuning_SkipsCgroupWhenLimitSet(t *testing.T) {
	read := func(path string) ([]byte, error) {
		t.Errorf("read %q although GOMEMLIMIT is set", path)
		return nil, fs.ErrNotExist
	}
	planGCTuning(fakeEnv(map[string]string{"GOMEMLIMIT": "1GiB"}), read)
}

// gcSettings reads the live GOGC and memory limit through runtime/metrics,
// which, unlike the debug setters, does not change them.
func gcSettings(t *testing.T) (percent, limit int64) {
	t.Helper()
	s := []metrics.Sample{{Name: "/gc/gogc:percent"}, {Name: "/gc/gomemlimit:bytes"}}
	metrics.Read(s)
	for _, m := range s {
		if m.Value.Kind() != metrics.KindUint64 {
			t.Fatalf("metric %s unsupported (kind %v)", m.Name, m.Value.Kind())
		}
	}
	return int64(s[0].Value.Uint64()), int64(s[1].Value.Uint64())
}

// TestGCTuningApply checks that apply installs exactly the planned settings
// and leaves a zero field alone. It restores the process settings afterwards.
func TestGCTuningApply(t *testing.T) {
	prevPercent := debug.SetGCPercent(100)
	prevLimit := debug.SetMemoryLimit(math.MaxInt64)
	t.Cleanup(func() {
		debug.SetGCPercent(prevPercent)
		debug.SetMemoryLimit(prevLimit)
	})

	gcTuning{gcPercent: serverGCPercent, memoryLimit: 512 << 20}.apply()
	if p, l := gcSettings(t); p != serverGCPercent || l != 512<<20 {
		t.Errorf("after apply: GOGC %d, limit %d; want %d, %d", p, l, serverGCPercent, 512<<20)
	}

	// A zero plan changes nothing.
	gcTuning{}.apply()
	if p, l := gcSettings(t); p != serverGCPercent || l != 512<<20 {
		t.Errorf("zero plan changed the settings to GOGC %d, limit %d", p, l)
	}
}

func TestGCTuningString(t *testing.T) {
	tests := []struct {
		in   gcTuning
		want []string
	}{
		{gcTuning{gcPercent: 400, memoryLimit: 435 << 20}, []string{"GOGC=400", "memory limit 435 MiB", "85%"}},
		{gcTuning{}, []string{"GOGC from the environment", "no memory limit"}},
	}
	for _, tt := range tests {
		got := tt.in.String()
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v.String() = %q, want it to contain %q", tt.in, got, w)
			}
		}
	}
}
