// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"

	mcpmcp "github.com/mark3labs/mcp-go/mcp"
)

// toolBenchQueries are fixed so results stay comparable across commits.
var toolBenchQueries = []struct{ name, sql string }{
	{"small", "SELECT id, name FROM users WHERE id = 1"},
	{"medium", "SELECT u.id, u.name, COUNT(o.id) AS orders, SUM(o.total) AS spent " +
		"FROM users u LEFT JOIN orders o ON o.user_id = u.id " +
		"WHERE u.created_at > '2024-01-01' AND u.status IN ('active', 'trial') " +
		"GROUP BY u.id, u.name HAVING COUNT(o.id) > 2 ORDER BY spent DESC LIMIT 50"},
	{"large", "SELECT " + strings.TrimSuffix(strings.Repeat("c, ", 120), ", ") +
		" FROM t WHERE " + strings.TrimSuffix(strings.Repeat("a = 1 AND ", 80), " AND ")},
}

type toolHandler = func(context.Context, mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error)

var toolBenchHandlers = []struct {
	name string
	call toolHandler
}{
	{"validate", handleValidateSQL},
	{"parse", handleParseSQL},
	{"metadata", handleExtractMetadata},
	{"lint", handleLintSQL},
	{"format", handleFormatSQL},
	{"security", handleSecurityScan},
	{"analyze", handleAnalyzeSQL},
}

func callTool(h toolHandler, req mcpmcp.CallToolRequest) error {
	res, err := h(context.Background(), req)
	if err != nil {
		return err
	}
	if res == nil || res.IsError {
		return fmt.Errorf("tool returned an error result: %+v", res)
	}
	return nil
}

// BenchmarkTools measures each MCP tool handler end to end: argument decoding,
// the analysis and the JSON result, as the server drives them.
func BenchmarkTools(b *testing.B) {
	for _, h := range toolBenchHandlers {
		b.Run(h.name, func(b *testing.B) {
			for _, q := range toolBenchQueries {
				b.Run(q.name, func(b *testing.B) {
					req := makeReq(map[string]any{"sql": q.sql})
					if err := callTool(h.call, req); err != nil {
						b.Fatalf("%s/%s: %v", h.name, q.name, err)
					}
					b.ReportAllocs()
					b.SetBytes(int64(len(q.sql)))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if err := callTool(h.call, req); err != nil {
							b.Fatalf("%s/%s: %v", h.name, q.name, err)
						}
					}
				})
			}
		})
	}
}

// BenchmarkToolsParallel runs the handlers from GOMAXPROCS goroutines, the way
// a server with concurrent clients drives them. Run it with -cpu 1,8 to see
// both the per-request cost and the throughput under load.
func BenchmarkToolsParallel(b *testing.B) {
	for _, h := range toolBenchHandlers {
		b.Run(h.name, func(b *testing.B) {
			req := makeReq(map[string]any{"sql": toolBenchQueries[1].sql})
			if err := callTool(h.call, req); err != nil {
				b.Fatalf("%s: %v", h.name, err)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := callTool(h.call, req); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}
