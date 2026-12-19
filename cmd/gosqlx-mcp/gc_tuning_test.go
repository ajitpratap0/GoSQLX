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

// fakeCgroup is a readFile that serves content for the root memory.max and
// fs.ErrNotExist for every other path. content nil means the file is absent.
func fakeCgroup(t *testing.T, content *string) func(string) ([]byte, error) {
	t.Helper()
	files := map[string]string{}
	if content != nil {
		files[cgroupRoot+"/memory.max"] = *content
	}
	return fakeFiles(files)
}

// fakeFiles is a readFile over a fixed path-to-content map.
func fakeFiles(files map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if c, ok := files[p]; ok {
			return []byte(c), nil
		}
		return nil, fs.ErrNotExist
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

// TestCgroupMemoryLimit_Nested checks that the limit comes from the process's
// own cgroup (not the root) and that a tighter ancestor limit wins.
func TestCgroupMemoryLimit_Nested(t *testing.T) {
	const mib = 1 << 20
	tests := []struct {
		name  string
		files map[string]string
		want  int64
		ok    bool
	}{
		{
			name: "own cgroup limit, host without cgroup namespace",
			files: map[string]string{
				procSelfCgroup: "0::/system.slice/mcp.service\n",
				cgroupRoot + "/system.slice/mcp.service/memory.max": "536870912\n",
				cgroupRoot + "/system.slice/memory.max":             "max\n",
			},
			want: 512 * mib, ok: true,
		},
		{
			name: "tighter ancestor limit wins",
			files: map[string]string{
				procSelfCgroup:                   "0::/a/b/c\n",
				cgroupRoot + "/a/b/c/memory.max": "max\n",
				cgroupRoot + "/a/b/memory.max":   "268435456\n",
				cgroupRoot + "/a/memory.max":     "1073741824\n",
			},
			want: 256 * mib, ok: true,
		},
		{
			name: "own limit tighter than ancestor",
			files: map[string]string{
				procSelfCgroup:                 "0::/a/b\n",
				cgroupRoot + "/a/b/memory.max": "134217728\n",
				cgroupRoot + "/a/memory.max":   "1073741824\n",
			},
			want: 128 * mib, ok: true,
		},
		{
			name: "no limit anywhere",
			files: map[string]string{
				procSelfCgroup:                 "0::/a/b\n",
				cgroupRoot + "/a/b/memory.max": "max\n",
			},
		},
		{
			name: "container with a cgroup namespace reads its own root",
			files: map[string]string{
				procSelfCgroup:             "0::/\n",
				cgroupRoot + "/memory.max": "1073741824\n",
			},
			want: 1024 * mib, ok: true,
		},
		{
			name: "cgroup v1 listing is ignored",
			files: map[string]string{
				procSelfCgroup: "4:memory:/a\n3:cpu:/a\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := cgroupMemoryLimit(fakeFiles(tt.files))
			if got != tt.want || ok != tt.ok {
				t.Errorf("cgroupMemoryLimit = %d, %v; want %d, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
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
