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

package mcp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/leakcheck"
	"github.com/ajitpratap0/GoSQLX/internal/mcphttp"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestNew_CreatesServer(t *testing.T) {
	cfg := DefaultConfig()
	srv := New(cfg)
	if srv == nil {
		t.Fatal("New() returned nil")
	}
	if srv.cfg != cfg {
		t.Error("cfg not stored on server")
	}
	if srv.mcpSrv == nil {
		t.Error("mcpSrv is nil after New()")
	}
}

func TestServer_AuthDisabled(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.AuthEnabled() {
		t.Error("DefaultConfig should have auth disabled")
	}
	srv := New(cfg)
	if srv == nil {
		t.Fatal("New() returned nil")
	}
}

func TestServer_AuthEnabled(t *testing.T) {
	cfg := &Config{Host: "127.0.0.1", Port: 8080, AuthToken: "testtoken"}
	if !cfg.AuthEnabled() {
		t.Error("Config with AuthToken should have auth enabled")
	}
	srv := New(cfg)
	if srv == nil {
		t.Fatal("New() returned nil")
	}
}

// checkNoLeaks fails t if the goroutine leak detector reports a goroutine
// blocked forever in GoSQLX or mcp-go code (the transport this package runs).
func checkNoLeaks(t *testing.T) {
	t.Helper()
	leakcheck.Check(t, leakcheck.Module, "github.com/mark3labs/mcp-go/")
}

// freePort asks the OS for an available TCP port on localhost.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to find free port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestServer_Start_And_Shutdown(t *testing.T) {
	port := freePort(t)
	cfg := &Config{Host: "127.0.0.1", Port: port}
	srv := New(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	// Poll until the server is accepting connections.
	addr := fmt.Sprintf("http://127.0.0.1:%d/mcp", port)
	ready := false
	for i := 0; i < 50; i++ {
		resp, err := http.Post(addr, "application/json", nil)
		if err == nil {
			resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("server did not become ready within timeout")
	}

	// Cancel context to trigger graceful shutdown.
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down within 5s")
	}
	checkNoLeaks(t)
}

func TestServer_Start_PortInUse(t *testing.T) {
	// Occupy a port.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	cfg := &Config{Host: "127.0.0.1", Port: port}
	srv := New(cfg)

	// Start should fail immediately because the port is occupied.
	err = srv.Start(context.Background())
	if err == nil {
		t.Fatal("expected error when port is in use, got nil")
	}
}

func TestServer_Start_WithAuth(t *testing.T) {
	port := freePort(t)
	token := "secret-test-token"
	cfg := &Config{Host: "127.0.0.1", Port: port, AuthToken: token}
	srv := New(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	// Wait for server to be ready.
	addr := fmt.Sprintf("http://127.0.0.1:%d/mcp", port)
	ready := false
	for i := 0; i < 50; i++ {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("server did not become ready within timeout")
	}

	// A client of its own without keep-alives: a pooled transport may dial a
	// spare connection that never sends a request, and Shutdown waits up to
	// 5s for such a new connection before closing it.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	// Request without auth token should get 401.
	resp, err := client.Get(addr)
	if err != nil {
		t.Fatalf("GET request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// Start applies the shared header value limit: one value over it is
	// refused with 431 before auth runs.
	req, err := http.NewRequest(http.MethodGet, addr, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for i := range mcphttp.MaxHeaderValueCount + 1 {
		req.Header.Add("X-Pad", strconv.Itoa(i))
	}
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET with too many header values: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("%d header values: status %d, want 431", mcphttp.MaxHeaderValueCount+1, resp.StatusCode)
	}

	// Clean up.
	cancel()
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down within 5s")
	}
}

// TestValidateSQL_DialectEnumMatchesLibrary guards against the validate_sql
// tool schema drifting from the dialects the library accepts.
func TestValidateSQL_DialectEnumMatchesLibrary(t *testing.T) {
	srv := New(DefaultConfig())
	tool := srv.mcpSrv.GetTool("validate_sql")
	if tool == nil {
		t.Fatal("validate_sql tool not registered")
	}
	prop, ok := tool.Tool.InputSchema.Properties["dialect"].(map[string]any)
	if !ok {
		t.Fatalf("dialect property has unexpected type %T", tool.Tool.InputSchema.Properties["dialect"])
	}
	got, ok := prop["enum"].([]string)
	if !ok {
		t.Fatalf("dialect enum has unexpected type %T", prop["enum"])
	}
	// The enum is the canonical names followed by the accepted aliases.
	want := append(append([]string{}, sqlkeywords.DialectNames()...), sqlkeywords.DialectAliases()...)
	sort.Strings(want[len(sqlkeywords.DialectNames()):])
	if !reflect.DeepEqual(got, want) {
		t.Errorf("validate_sql dialect enum = %v, want %v", got, want)
	}
}
