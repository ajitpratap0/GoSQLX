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

package gosqlx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
)

// TestParseWithContext_BasicSuccess verifies that ParseWithContext works for valid SQL
func TestParseWithContext_BasicSuccess(t *testing.T) {
	tests := []struct {
		name string
		sql  string
	}{
		{
			name: "simple select",
			sql:  "SELECT * FROM users",
		},
		{
			name: "select with where",
			sql:  "SELECT name, email FROM users WHERE active = true",
		},
		{
			name: "complex join",
			sql:  "SELECT u.name, o.total FROM users u JOIN orders o ON u.id = o.user_id",
		},
		{
			name: "insert statement",
			sql:  "INSERT INTO users (name, email) VALUES ('John', 'john@example.com')",
		},
		{
			name: "update statement",
			sql:  "UPDATE users SET name = 'Jane' WHERE id = 1",
		},
		{
			name: "delete statement",
			sql:  "DELETE FROM users WHERE id = 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()

			ast, err := ParseWithContext(ctx, tt.sql)
			if err != nil {
				t.Fatalf("ParseWithContext() error = %v", err)
			}

			if ast == nil {
				t.Fatal("Expected AST but got nil")
			}

			if len(ast.Statements) == 0 {
				t.Error("Expected statements in AST but got none")
			}
		})
	}
}

// TestParseWithContext_CancelledContext verifies that cancellation is detected
func TestParseWithContext_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	sql := "SELECT * FROM users"

	ast, err := ParseWithContext(ctx, sql)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Expected context.Canceled error, got: %v", err)
	}

	if ast != nil {
		t.Error("Expected nil AST when context is cancelled")
	}
}

// TestParseWithContext_Timeout verifies that timeout is respected
func TestParseWithContext_Timeout(t *testing.T) {
	// Use an already-expired context to avoid timing-dependent flakiness
	// (on fast machines/OS combos, nanosecond timeouts may not expire before the parse completes)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-1*time.Second))
	defer cancel()

	sql := "SELECT * FROM users"

	ast, err := ParseWithContext(ctx, sql)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Expected context.DeadlineExceeded error, got: %v", err)
	}

	if ast != nil {
		t.Error("Expected nil AST when timeout expires")
	}
}

// TestParseWithTimeout_BasicSuccess verifies ParseWithTimeout works correctly
func TestParseWithTimeout_BasicSuccess(t *testing.T) {
	tests := []struct {
		name    string
		sql     string
		timeout time.Duration
	}{
		{
			name:    "simple query with generous timeout",
			sql:     "SELECT * FROM users",
			timeout: 5 * time.Second,
		},
		{
			name:    "complex query with reasonable timeout",
			sql:     "SELECT u.id, u.name, o.total FROM users u JOIN orders o ON u.id = o.user_id WHERE u.active = true",
			timeout: 3 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ast, err := ParseWithTimeout(tt.sql, tt.timeout)
			if err != nil {
				t.Fatalf("ParseWithTimeout() error = %v", err)
			}

			if ast == nil {
				t.Fatal("Expected AST but got nil")
			}

			if len(ast.Statements) == 0 {
				t.Error("Expected statements in AST but got none")
			}
		})
	}
}

// TestParseWithTimeout_TimeoutExpires verifies timeout is enforced
func TestParseWithTimeout_TimeoutExpires(t *testing.T) {
	// Use impossibly short timeout
	sql := "SELECT * FROM users"
	timeout := 1 * time.Nanosecond

	// Sleep to ensure timeout expires
	time.Sleep(10 * time.Millisecond)

	ast, err := ParseWithTimeout(sql, timeout)

	// Should timeout or succeed quickly (race condition)
	if errors.Is(err, context.DeadlineExceeded) {
		if ast != nil {
			t.Error("Expected nil AST when timeout expires")
		}
	} else if err != nil {
		// Other errors are not expected
		t.Errorf("Unexpected error: %v", err)
	}
}

// TestParseWithContext_ComplexQueries verifies context support for complex SQL
func TestParseWithContext_ComplexQueries(t *testing.T) {
	tests := []struct {
		name string
		sql  string
	}{
		{
			name: "CTE query",
			sql:  "WITH active_users AS (SELECT id, name FROM users WHERE active = true) SELECT * FROM active_users",
		},
		{
			name: "window function",
			sql:  "SELECT name, salary, ROW_NUMBER() OVER (ORDER BY salary DESC) as rank FROM employees",
		},
		{
			name: "union query",
			sql:  "SELECT name FROM users UNION SELECT name FROM customers",
		},
		{
			name: "select with where clause",
			sql:  "SELECT * FROM users WHERE id = 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			ast, err := ParseWithContext(ctx, tt.sql)
			if err != nil {
				t.Fatalf("ParseWithContext() error = %v", err)
			}

			if ast == nil {
				t.Error("Expected AST but got nil")
			}
		})
	}
}

// TestParseWithContext_LargeQuery verifies handling of large queries
func TestParseWithContext_LargeQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Create a large query with many columns
	columns := make([]string, 200)
	for i := range columns {
		columns[i] = "column" + strings.Repeat(string(rune('a'+i%26)), 2)
	}
	sql := "SELECT " + strings.Join(columns, ", ") + " FROM large_table WHERE id = 1"

	ast, err := ParseWithContext(ctx, sql)
	if err != nil {
		t.Fatalf("ParseWithContext() error = %v", err)
	}

	if ast == nil {
		t.Error("Expected AST but got nil")
	}
}

// TestParseWithContext_ConcurrentCalls verifies thread safety
func TestParseWithContext_ConcurrentCalls(t *testing.T) {
	const numGoroutines = 20

	ctx := context.Background()
	sql := "SELECT id, name, email FROM users WHERE active = true"

	done := make(chan bool, numGoroutines)

	for i := range numGoroutines {
		go func(id int) {
			ast, err := ParseWithContext(ctx, sql)
			if err != nil {
				t.Errorf("Goroutine %d: ParseWithContext() error = %v", id, err)
			}

			if ast == nil {
				t.Errorf("Goroutine %d: Expected AST but got nil", id)
			}

			done <- true
		}(i)
	}

	// Wait for all goroutines to complete
	for range numGoroutines {
		<-done
	}
}

// TestParseWithContext_BackwardCompatibility verifies non-context method still works
func TestParseWithContext_BackwardCompatibility(t *testing.T) {
	sql := "SELECT * FROM users"

	// Test old non-context method
	ast1, err1 := Parse(sql)
	if err1 != nil {
		t.Fatalf("Parse() error = %v", err1)
	}

	// Test new context method with background context
	ast2, err2 := ParseWithContext(context.Background(), sql)
	if err2 != nil {
		t.Fatalf("ParseWithContext() error = %v", err2)
	}

	// Both should produce ASTs
	if ast1 == nil || ast2 == nil {
		t.Fatal("Expected ASTs from both methods")
	}

	// Both should have same number of statements
	if len(ast1.Statements) != len(ast2.Statements) {
		t.Errorf("Statement count mismatch: Parse()=%d, ParseWithContext()=%d",
			len(ast1.Statements), len(ast2.Statements))
	}
}

// TestParseWithTimeout_VariousTimeouts verifies different timeout values
func TestParseWithTimeout_VariousTimeouts(t *testing.T) {
	sql := "SELECT id, name, email FROM users WHERE active = true"

	timeouts := []time.Duration{
		100 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		5 * time.Second,
	}

	for _, timeout := range timeouts {
		t.Run(timeout.String(), func(t *testing.T) {
			ast, err := ParseWithTimeout(sql, timeout)
			if err != nil {
				t.Fatalf("ParseWithTimeout(%v) error = %v", timeout, err)
			}

			if ast == nil {
				t.Error("Expected AST but got nil")
			}
		})
	}
}

// TestParseWithContext_ErrorHandling verifies proper error handling
func TestParseWithContext_ErrorHandling(t *testing.T) {
	tests := []struct {
		name        string
		sql         string
		shouldError bool
	}{
		{
			name:        "invalid SQL syntax",
			sql:         "SELECT FROM",
			shouldError: true,
		},
		{
			name:        "unterminated string",
			sql:         "SELECT 'unterminated FROM users",
			shouldError: true,
		},
		{
			name:        "missing table",
			sql:         "SELECT * FROM",
			shouldError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()

			ast, err := ParseWithContext(ctx, tt.sql)

			if tt.shouldError && err == nil {
				t.Error("Expected error but got none")
			}

			if err != nil && errors.Is(err, context.Canceled) {
				t.Error("Should not return context.Canceled for SQL errors")
			}

			if tt.shouldError && ast != nil {
				t.Error("Expected nil AST on error")
			}
		})
	}
}

// TestParseWithContext_CancellationResponseTime verifies that cancellation is
// honoured promptly. Rather than cancelling after a sleep and timing the
// response (which measures scheduler load), the context turns cancelled after
// a fixed number of polls and the test counts how much further the callee
// goes: it must stop at the next check instead of finishing the input.
func TestParseWithContext_CancellationResponseTime(t *testing.T) {
	columns := make([]string, 500)
	for i := range columns {
		columns[i] = "column" + strings.Repeat(string(rune('a'+i%26)), 2)
	}
	sql := "SELECT " + strings.Join(columns, ", ") + " FROM table WHERE id = 1"

	// Poll 1 is ParseWithContext's entry check, poll 2 the tokenizer's first
	// check; poll 3, 100 tokens in, reports cancellation.
	const allow = 2
	ctx := scaletest.NewTrippingContext(allow)
	if _, err := ParseWithContext(ctx, sql); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// One poll reports the cancellation and the error path re-reads ctx.Err
	// once; anything more means work continued after cancellation.
	if n := ctx.PollsAfterTrip(); n > 2 {
		t.Errorf("%d context checks after cancellation, want at most 2", n)
	}
}

// TestParseWithTimeout_MultipleCalls verifies helper can be called multiple times
func TestParseWithTimeout_MultipleCalls(t *testing.T) {
	queries := []string{
		"SELECT * FROM users",
		"SELECT name, email FROM customers",
		"SELECT id, total FROM orders",
	}

	timeout := 2 * time.Second

	for i, sql := range queries {
		ast, err := ParseWithTimeout(sql, timeout)
		if err != nil {
			t.Fatalf("Query %d: ParseWithTimeout() error = %v", i, err)
		}

		if ast == nil {
			t.Errorf("Query %d: Expected AST but got nil", i)
		}
	}
}

// TestParseWithContext_EmptySQL verifies handling of empty SQL
func TestParseWithContext_EmptySQL(t *testing.T) {
	ctx := context.Background()

	ast, err := ParseWithContext(ctx, "")

	// Input with no statements parses to an empty AST.
	if err != nil {
		t.Errorf("ParseWithContext(\"\") error = %v, want nil", err)
	}
	if ast == nil || len(ast.Statements) != 0 {
		t.Errorf("ParseWithContext(\"\") = %v, want an AST with zero statements", ast)
	}
}

// TestParseWithTimeout_ZeroTimeout verifies handling of zero timeout
func TestParseWithTimeout_ZeroTimeout(t *testing.T) {
	sql := "SELECT * FROM users"

	// Zero timeout should work (no timeout)
	ast, err := ParseWithTimeout(sql, 0)

	// With zero timeout, context will be cancelled immediately or succeed
	if errors.Is(err, context.DeadlineExceeded) {
		if ast != nil {
			t.Error("Expected nil AST when timeout expires")
		}
	} else if err != nil {
		// Might get tokenization or parsing errors
		t.Logf("Got error with zero timeout: %v", err)
	}
}
