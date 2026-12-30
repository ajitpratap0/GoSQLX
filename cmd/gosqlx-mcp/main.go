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

// Package main is the entry point for the gosqlx-mcp MCP server.
//
// The server exposes GoSQLX SQL processing capabilities as MCP tools
// accessible over streamable HTTP transport.
//
// # Environment variables
//
//	GOSQLX_MCP_HOST        bind host (default: 127.0.0.1)
//	GOSQLX_MCP_PORT        bind port (default: 8080)
//	GOSQLX_MCP_AUTH_TOKEN  bearer token; empty disables auth
//	GOSQLX_MCP_OPENAI_APPS_CHALLENGE  ChatGPT app domain-verification token
//	GOSQLX_MCP_TRUSTED_PROXY_HEADER   trusted client-IP header (e.g. CF-Connecting-IP)
//	GOSQLX_MCP_TRUSTED_PROXY_HOPS     trusted proxies appending to X-Forwarded-For
//	GOSQLX_MCP_TRUSTED_PROXY_SECRET_HEADER  header carrying the proxy shared secret
//	GOSQLX_MCP_TRUSTED_PROXY_SECRET   shared secret; forwarded IPs are trusted only
//	                                  on requests that carry it
//
// Pass --stdio to serve MCP over stdin/stdout instead of HTTP, --version to
// print the version and --help to print the usage. Any other argument is an
// error, so that a mistyped --stdio does not start an HTTP server.
//
// # Garbage collector defaults
//
// The server is long-lived and its requests allocate a few kilobytes each
// against Go's 4 MB minimum heap, so at the default GOGC=100 a collection
// starts every few thousand requests and costs mutator time (write barriers,
// assists, sweeping) well beyond the GC CPU it accounts for. Unless the
// operator sets them, the server therefore uses:
//
//	GOGC        400 (debug.SetGCPercent)
//	GOMEMLIMIT  85% of the tightest cgroup v2 memory.max, from the process's
//	            own cgroup (/proc/self/cgroup) up to the root, when one is a
//	            number (debug.SetMemoryLimit); otherwise none
//
// GOGC=400 cut CPU per stdio tool call by 10-13% at GOMAXPROCS=4 (3-6% at
// 1) for about 13 MB more RSS; the memory limit keeps a larger heap goal from
// pushing a container into the OOM killer. Setting either variable, to any
// value, leaves that setting to the Go runtime. Only this binary tunes the
// collector: the CLI and the library packages keep Go's defaults.
//
// # Usage
//
//	gosqlx-mcp
//	GOSQLX_MCP_PORT=9090 gosqlx-mcp
//	GOSQLX_MCP_AUTH_TOKEN=secret gosqlx-mcp
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/mcphttp"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	gosqlxmcp "github.com/ajitpratap0/GoSQLX/pkg/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
)

// HTTP server limits. See runHTTP for why there is no Read/WriteTimeout.
const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 32 << 10 // 32KB
	// otherBodyTimeout bounds request-body reads on routes other than /mcp,
	// which never read a body. net/http drains an unread body (up to 256KB)
	// before replying, so without a deadline a trickled body holds the
	// connection open forever. /mcp sets its own deadline in the rate limiter.
	otherBodyTimeout = 30 * time.Second
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "gosqlx-mcp: %v\n", err)
		os.Exit(1)
	}
}

const usage = `gosqlx-mcp serves the GoSQLX SQL tools over the Model Context Protocol.

Usage:
  gosqlx-mcp            serve MCP over HTTP on 127.0.0.1:8080
  gosqlx-mcp --stdio    serve MCP over stdin/stdout, for clients that start it
  gosqlx-mcp --version  print the version
  gosqlx-mcp --help     print this help

Environment variables for HTTP:
  GOSQLX_MCP_HOST        bind host (default 127.0.0.1)
  GOSQLX_MCP_PORT        bind port (default 8080)
  GOSQLX_MCP_AUTH_TOKEN  bearer token; empty disables auth

All settings: https://github.com/ajitpratap0/GoSQLX/blob/main/docs/MCP_GUIDE.md
`

func run(args []string, stdout io.Writer) error {
	stdio := false
	for _, arg := range args {
		switch arg {
		case "--stdio", "-stdio":
			stdio = true
		case "--help", "-help", "-h":
			_, err := io.WriteString(stdout, usage)
			return err
		case "--version", "-version":
			_, err := fmt.Fprintf(stdout, "gosqlx-mcp %s\n", gosqlx.Version)
			return err
		default:
			return fmt.Errorf("unknown argument %q; run gosqlx-mcp --help for the usage", arg)
		}
	}

	// Tune the collector before either transport starts serving, so both
	// paths run with the same GC settings.
	gc := planGCTuning(os.LookupEnv, os.ReadFile)
	gc.apply()

	// --stdio is used when a client or mcp-proxy starts the server as a subprocess.
	if stdio {
		return runStdio()
	}
	return runHTTP(gc)
}

// Garbage collector defaults of the server; see the package documentation.
const (
	// serverGCPercent is the GOGC the server runs with when GOGC is unset.
	serverGCPercent = 400
	// cgroupRoot is where cgroup v2 is mounted; each cgroup directory holds a
	// memory.max file with a byte count, or "max" when there is no limit.
	cgroupRoot = "/sys/fs/cgroup"
	// procSelfCgroup names the process's cgroup ("0::<path>" under cgroup v2).
	procSelfCgroup = "/proc/self/cgroup"
	// memoryLimitPercent of the cgroup limit becomes the soft memory limit
	// when GOMEMLIMIT is unset. The rest is headroom for memory the limit
	// does not govern well (goroutine stacks, cgo, the OS page cache).
	memoryLimitPercent = 85
)

// gcTuning records the collector settings the server applies on top of the
// runtime's own. A zero field leaves that setting to the runtime.
type gcTuning struct {
	gcPercent   int   // passed to debug.SetGCPercent when non-zero
	memoryLimit int64 // passed to debug.SetMemoryLimit when positive
}

// planGCTuning decides the server's GC settings from the environment
// (lookupEnv, normally os.LookupEnv) and the cgroup limit (read with
// readFile, normally os.ReadFile). An operator's GOGC or GOMEMLIMIT always
// wins: a variable that is set to a non-empty value, valid or not, is left
// to the runtime. An empty value counts as unset, as it does for the runtime.
func planGCTuning(lookupEnv func(string) (string, bool), readFile func(string) ([]byte, error)) gcTuning {
	var t gcTuning
	if !envSet(lookupEnv, "GOGC") {
		t.gcPercent = serverGCPercent
	}
	if !envSet(lookupEnv, "GOMEMLIMIT") {
		if limit, ok := cgroupMemoryLimit(readFile); ok {
			// Divide first: limit*85 overflows int64 for "huge" limits.
			t.memoryLimit = limit / 100 * memoryLimitPercent
		}
	}
	return t
}

// envSet reports whether the environment variable key holds a non-empty value.
func envSet(lookupEnv func(string) (string, bool), key string) bool {
	v, ok := lookupEnv(key)
	return ok && strings.TrimSpace(v) != ""
}

// cgroupMemoryLimit returns the effective cgroup v2 memory limit in bytes:
// the smallest finite memory.max on the path from the process's own cgroup up
// to the cgroup root. The process's cgroup comes from /proc/self/cgroup, so a
// host without a cgroup namespace (where /sys/fs/cgroup is the root, not the
// process's cgroup) is handled, and so is a limit set on an ancestor of the
// process's cgroup. ok is false when no level has a finite limit of at least
// 100 bytes (smaller limits would round the soft limit to zero), as on hosts
// without cgroup v2 (macOS, Windows, cgroup v1).
func cgroupMemoryLimit(readFile func(string) ([]byte, error)) (limit int64, ok bool) {
	dir := processCgroupDir(readFile)
	for {
		if n, found := readCgroupMax(readFile, path.Join(cgroupRoot, dir, "memory.max")); found && (!ok || n < limit) {
			limit, ok = n, true
		}
		if dir == "/" {
			return limit, ok
		}
		dir = path.Dir(dir)
	}
}

// processCgroupDir returns the process's cgroup v2 path relative to the
// cgroup root ("/" inside a cgroup namespace), or "/" when it is unknown.
func processCgroupDir(readFile func(string) ([]byte, error)) string {
	b, err := readFile(procSelfCgroup)
	if err != nil {
		return "/"
	}
	for _, line := range strings.Split(string(b), "\n") {
		// cgroup v2 has a single "0::<path>" entry.
		if p, found := strings.CutPrefix(line, "0::"); found {
			p = path.Clean("/" + strings.TrimSpace(strings.TrimSuffix(p, " (deleted)")))
			return p
		}
	}
	return "/"
}

// readCgroupMax parses one memory.max file; found is false when it is
// unreadable, "max", or not an integer of at least 100.
func readCgroupMax(readFile func(string) ([]byte, error), file string) (n int64, found bool) {
	b, err := readFile(file)
	if err != nil {
		return 0, false
	}
	n, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 100 {
		return 0, false
	}
	return n, true
}

// apply installs the settings in the running process.
func (t gcTuning) apply() {
	if t.gcPercent != 0 {
		debug.SetGCPercent(t.gcPercent)
	}
	if t.memoryLimit > 0 {
		debug.SetMemoryLimit(t.memoryLimit)
	}
}

// String describes the settings for the startup log.
func (t gcTuning) String() string {
	gogc := "GOGC from the environment"
	if t.gcPercent != 0 {
		gogc = "GOGC=" + strconv.Itoa(t.gcPercent)
	}
	limit := "no memory limit set by the server"
	if t.memoryLimit > 0 {
		limit = fmt.Sprintf("memory limit %d MiB (%d%% of the cgroup limit)", t.memoryLimit>>20, memoryLimitPercent)
	}
	return gogc + ", " + limit
}

// runStdio serves the MCP protocol over stdin/stdout.
// This mode is used when the binary is spawned by mcp-proxy.
func runStdio() error {
	cfg := gosqlxmcp.DefaultConfig()
	srv := gosqlxmcp.New(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stdioSrv := mcpserver.NewStdioServer(srv.MCPServer())
	stdioSrv.SetErrorLogger(log.New(os.Stderr, "gosqlx-mcp: ", log.LstdFlags))
	return stdioSrv.Listen(ctx, os.Stdin, os.Stdout)
}

// runHTTP serves the MCP protocol over streamable HTTP transport. gc is the
// collector tuning run applied, reported in the startup log.
func runHTTP(gc gcTuning) error {
	cfg, err := gosqlxmcp.LoadConfig()
	if err != nil {
		return fmt.Errorf("configuration error: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := gosqlxmcp.New(cfg)

	httpSrv := newHTTPServer(cfg, srv)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	log.Printf("gosqlx-mcp: listening on %s (auth=%v, client-ip=%s, gc: %s)\n", cfg.Addr(), cfg.AuthEnabled(), clientIPSource(cfg), gc)
	if msg := sharedClientIPWarning(cfg); msg != "" {
		log.Print(msg)
	}
	if msg := unauthenticatedExposureWarning(cfg); msg != "" {
		log.Print(msg)
	}
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}

// newHTTPServer builds the http.Server for runHTTP.
//
// No ReadTimeout/WriteTimeout: they would cut off long-lived GET (SSE)
// streams. POST bodies get their own read deadline in the rate-limit
// middleware; IdleTimeout closes idle keep-alive connections.
func newHTTPServer(cfg *gosqlxmcp.Config, srv *gosqlxmcp.Server) *http.Server {
	return &http.Server{
		Addr:              cfg.Addr(),
		Handler:           withBodyDeadline(newMux(cfg, srv), otherBodyTimeout),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		// See mcphttp.MaxHeaderValueCount; over-limit requests get 431.
		MaxHeaderValueCount: mcphttp.MaxHeaderValueCount,
	}
}

// withBodyDeadline sets a read deadline of timeout on every request outside
// /mcp, so slow or stalled bodies sent to /health, the challenge route or an
// unknown path cannot keep connections open. /mcp is left alone: its POST
// bodies get a deadline in the rate limiter and its GET (SSE) streams must
// not be cut off.
func withBodyDeadline(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" && !strings.HasPrefix(r.URL.Path, "/mcp/") {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(timeout))
		}
		next.ServeHTTP(w, r)
	})
}

// clientIPSource describes where rate limiting takes the client IP from. It
// names the secret header when one gates the forwarded address, but never
// the secret itself.
func clientIPSource(cfg *gosqlxmcp.Config) string {
	var src string
	switch {
	case cfg.TrustedProxyHeader != "":
		src = cfg.TrustedProxyHeader
	case cfg.TrustedProxyHops > 0:
		src = fmt.Sprintf("X-Forwarded-For[-%d]", cfg.TrustedProxyHops)
	default:
		return "RemoteAddr"
	}
	if cfg.TrustedProxySecretHeader != "" {
		src += " when " + cfg.TrustedProxySecretHeader + " matches, else RemoteAddr"
	}
	return src
}

// sharedClientIPWarning returns the startup warning logged when rate limiting
// is keyed on RemoteAddr only, or "" when a trusted proxy is configured.
func sharedClientIPWarning(cfg *gosqlxmcp.Config) string {
	if cfg.TrustedProxyHeader != "" || cfg.TrustedProxyHops > 0 {
		return ""
	}
	return "gosqlx-mcp: warning: no trusted proxy configured, so rate limits are keyed on the TCP peer address. " +
		"If this server runs behind a reverse proxy or load balancer, every client shares the proxy's " +
		"rate-limit bucket and per-client GET (SSE) stream cap. Set GOSQLX_MCP_TRUSTED_PROXY_HEADER " +
		"or GOSQLX_MCP_TRUSTED_PROXY_HOPS (see docs/MCP_GUIDE.md, \"Client IP and reverse proxies\")."
}

// unauthenticatedExposureWarning returns the startup warning logged when the
// server binds a non-loopback address without a bearer token (for example the
// container image, which listens on 0.0.0.0), or "" otherwise.
func unauthenticatedExposureWarning(cfg *gosqlxmcp.Config) string {
	if cfg.AuthEnabled() || isLoopbackHost(cfg.Host) {
		return ""
	}
	return "gosqlx-mcp: warning: listening on " + cfg.Host + " without authentication; anyone who can reach " +
		"this port can call the tools. Set GOSQLX_MCP_AUTH_TOKEN, or publish the port on loopback only " +
		"(e.g. docker run -p 127.0.0.1:8080:8080)."
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP literal.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// newMux builds the HTTP routes:
//
//	/mcp, /mcp/  MCP streamable HTTP (rate limit → auth → MCP)
//	/health      liveness probe with version and tool count
//	/.well-known/openai-apps-challenge  ChatGPT app domain verification (only when configured)
//
// Every other path (including OAuth discovery probes from connector wizards)
// returns 404, which tells clients that no OAuth is configured.
func newMux(cfg *gosqlxmcp.Config, srv *gosqlxmcp.Server) *http.ServeMux {
	handler := gosqlxmcp.NewRateLimitMiddleware(cfg, srv.Handler())

	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)
	mux.Handle("/mcp/", handler)

	health, _ := json.Marshal(map[string]any{
		"status":  "ok",
		"version": gosqlx.Version,
		"tools":   srv.ToolCount(),
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(health)
	})

	if token := cfg.OpenAIAppsChallenge; token != "" {
		mux.HandleFunc("/.well-known/openai-apps-challenge", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(token))
		})
	}
	return mux
}
