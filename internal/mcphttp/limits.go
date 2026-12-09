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

// Package mcphttp holds the HTTP server limits shared by the MCP server
// constructors in pkg/mcp (Server.Start) and cmd/gosqlx-mcp.
package mcphttp

// MaxHeaderValueCount is the http.Server.MaxHeaderValueCount for the MCP
// HTTP servers: the most header values a request may carry.
//
// A JSON-RPC client sends a handful of headers (Authorization, Content-Type,
// Accept, Mcp-Session-Id, Mcp-Protocol-Version, User-Agent), and a chain of
// reverse proxies adds a few dozen at most (X-Forwarded-*, Via, CDN headers).
// 64 leaves ample headroom for that while rejecting requests that pad the
// header block with hundreds of values (the net/http default is 500), which
// the server would otherwise parse and allocate for before any auth or rate
// limit check runs. Over-limit requests are answered with
// 431 Request Header Fields Too Large.
const MaxHeaderValueCount = 64
