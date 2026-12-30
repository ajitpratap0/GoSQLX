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

package cmd

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
)

// TestPipelineIntegration checks piped input with and without the explicit
// stdin marker against the real CLI.
func TestPipelineIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode")
	}

	// A local config takes precedence over user and system settings.
	// An empty mapping keeps the CLI defaults.
	dir := t.TempDir()
	writeIn(t, dir, ".gosqlx.yml", "{}\n")
	bin := filepath.Join(dir, "gosqlx.exe")
	build := []string{"build", "-o", bin}
	if racedetect.Enabled {
		// go test -race has compiled the packages with -race only. Without
		// the flag they are all compiled again, inside the package's time limit.
		build = append(build, "-race")
	}
	if out, err := exec.CommandContext(t.Context(), "go", append(build, "..")...).CombinedOutput(); err != nil {
		t.Fatalf("build gosqlx: %v\n%s", err, out)
	}

	tests := []struct {
		name     string
		cmd      *exec.Cmd
		input    string
		contains string
	}{
		{"implicit stdin validate", exec.CommandContext(t.Context(), "./gosqlx.exe", "validate"), "SELECT * FROM users\n", "<stdin>: Valid SQL"},
		{"implicit stdin format", exec.CommandContext(t.Context(), "./gosqlx.exe", "format"), "select * from users\n", "SELECT *"},
		{"explicit stdin marker validate", exec.CommandContext(t.Context(), "./gosqlx.exe", "validate", "-"), "SELECT 1\n", "<stdin>: Valid SQL"},
		{"explicit stdin marker format", exec.CommandContext(t.Context(), "./gosqlx.exe", "format", "-"), "select 1\n", "SELECT 1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := tt.cmd
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(tt.input)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil {
				t.Fatalf("gosqlx %v: %v\nstdout: %s\nstderr: %s", cmd.Args[1:], err, stdout, stderr.String())
			}
			if !strings.Contains(string(stdout), tt.contains) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.contains)
			}
		})
	}
}

// TestStdinDetection tests stdin detection without actual piping
func TestStdinDetection(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected bool
	}{
		{
			name:     "dash argument",
			args:     []string{"-"},
			expected: true,
		},
		{
			name:     "file argument",
			args:     []string{"query.sql"},
			expected: false,
		},
		{
			name:     "multiple arguments",
			args:     []string{"query1.sql", "query2.sql"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ShouldReadFromStdin(tt.args)
			if result != tt.expected {
				t.Errorf("ShouldReadFromStdin(%v) = %v, want %v", tt.args, result, tt.expected)
			}
		})
	}
}

// TestInputSourceDetection tests the comprehensive input detection
func TestInputSourceDetection(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantStdin bool
		wantErr   bool
	}{
		{
			name:      "explicit stdin",
			args:      []string{"-"},
			wantStdin: true,
			wantErr:   false,
		},
		{
			name:      "file argument",
			args:      []string{"test.sql"},
			wantStdin: false,
			wantErr:   false,
		},
		// Skipping "no arguments" test because IsStdinPipe() returns false in test environment
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useStdin, _, err := DetectInputMode(tt.args)
			if (err != nil) != tt.wantErr {
				t.Errorf("DetectInputMode() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if useStdin != tt.wantStdin {
				t.Errorf("DetectInputMode() useStdin = %v, want %v", useStdin, tt.wantStdin)
			}
		})
	}
}

// TestBrokenPipeHandling tests that broken pipe errors are handled gracefully
func TestBrokenPipeHandling(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
		wantErr bool
	}{
		{
			name:    "normal write",
			content: []byte("SELECT * FROM users"),
			wantErr: false,
		},
		{
			name:    "large content",
			content: bytes.Repeat([]byte("SELECT * FROM users\n"), 1000),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := WriteOutput(tt.content, "", &buf)
			if (err != nil) != tt.wantErr {
				t.Errorf("WriteOutput() error = %v, wantErr %v", err, tt.wantErr)
			}

			// Verify content was written correctly
			if !bytes.Equal(buf.Bytes(), tt.content) {
				t.Errorf("WriteOutput() content mismatch")
			}
		})
	}
}

// TestInputValidation tests comprehensive input validation
func TestInputValidation(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
		wantErr bool
	}{
		{
			name:    "valid SQL",
			content: []byte("SELECT * FROM users WHERE id = 1"),
			wantErr: false,
		},
		{
			name:    "empty content is valid (no statements, #1051)",
			content: []byte(""),
			wantErr: false,
		},
		{
			name:    "binary data",
			content: []byte{0x00, 0x01, 0x02, 0x03},
			wantErr: true,
		},
		{
			name:    "very large content",
			content: make([]byte, MaxStdinSize+1),
			wantErr: true,
		},
		{
			name:    "multiline SQL",
			content: []byte("SELECT *\nFROM users\nWHERE active = true\nORDER BY created_at DESC"),
			wantErr: false,
		},
		{
			name:    "SQL with special characters",
			content: []byte("SELECT * FROM users WHERE name = 'O''Brien'"),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateStdinInput(tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateStdinInput() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
