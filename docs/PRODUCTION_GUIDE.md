# GoSQLX Production Deployment Guide


Comprehensive guide for deploying GoSQLX in production environments.

## Executive Summary

This guide covers installing GoSQLX in a service, handling untrusted SQL safely, monitoring, and rollout. For measured performance, see the [benchmarks page](https://gosqlx.dev/benchmarks/).

## Prerequisites

### System Requirements
- **Go Version**: 1.27+ (latest stable recommended)
- **CPU**: Any modern architecture (x86_64, ARM64)  
- **OS**: Linux, macOS (prebuilt binaries need macOS 13 Ventura or later), Windows

### Dependencies
- **Core Library**: Zero external dependencies
- **Optional Tools**: Standard library only
- **Build Tools**: Go toolchain, Task (optional) - `go install github.com/go-task/task/v3/cmd/task@latest`

## Installation Methods

### 1. Go Module (Recommended)
```bash
go get github.com/ajitpratap0/GoSQLX
```

### 2. Source Build
```bash
git clone https://github.com/ajitpratap0/GoSQLX.git
cd GoSQLX
go mod download
go build ./pkg/...
```

### 3. Container Deployment
```dockerfile
FROM golang:1.27-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o app ./your-application

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/
COPY --from=builder /app/app .
CMD ["./app"]
```

## Basic Integration

### Simple Usage Pattern
```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    tree, err := gosqlx.Parse("SELECT id, name FROM users")
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(gosqlx.ExtractTables(tree)) // [users]
}
```

### Production-Ready Pattern
```go
package sqlprocessor

import (
    "context"
    "errors"
    "time"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

const maxQueryBytes = 1 << 20 // 1 MiB

var ErrTooLarge = errors.New("SQL query too large")

type SQLProcessor struct {
    dialect string
    timeout time.Duration
}

func NewSQLProcessor(dialect string) *SQLProcessor {
    return &SQLProcessor{dialect: dialect, timeout: 5 * time.Second}
}

// Tables checks the syntax of sql and returns the tables it uses.
func (p *SQLProcessor) Tables(ctx context.Context, sql string) ([]string, error) {
    if len(sql) > maxQueryBytes {
        return nil, ErrTooLarge
    }

    ctx, cancel := context.WithTimeout(ctx, p.timeout)
    defer cancel()

    // Parsing stops when the context ends, so no goroutine is left behind.
    tree, err := gosqlx.ParseTree(ctx, sql, gosqlx.WithDialect(p.dialect))
    if err != nil {
        return nil, err
    }
    defer tree.Release()

    return tree.Tables(), nil
}
```

## Architecture Patterns

### 1. gRPC service
```go
type SQLValidationService struct {
    processor *SQLProcessor
}

func (s *SQLValidationService) ValidateSQL(ctx context.Context, req *pb.ValidationRequest) (*pb.ValidationResponse, error) {
    tables, err := s.processor.Tables(ctx, req.Sql)
    if err != nil {
        return &pb.ValidationResponse{Valid: false, Error: err.Error()}, nil
    }
    return &pb.ValidationResponse{Valid: true, Tables: tables}, nil
}
```

### 2. HTTP handler
```go
func (h *Handler) ValidateSQLHandler(w http.ResponseWriter, r *http.Request) {
    var req struct {
        SQL string `json:"sql"`
    }

    // Leave room for the JSON around the query.
    body := http.MaxBytesReader(w, r.Body, 2*maxQueryBytes)
    if err := json.NewDecoder(body).Decode(&req); err != nil {
        http.Error(w, "invalid JSON", http.StatusBadRequest)
        return
    }

    w.Header().Set("Content-Type", "application/json")
    tables, err := h.processor.Tables(r.Context(), req.SQL)
    if err != nil {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": err.Error()})
        return
    }
    json.NewEncoder(w).Encode(map[string]any{"valid": true, "tables": tables})
}
```

### 3. Queue consumer
```go
func (c *Consumer) Run(ctx context.Context) {
    for message := range c.queue {
        tables, err := c.processor.Tables(ctx, message.SQL)
        if err != nil {
            c.handleError(message, err)
            continue
        }
        c.handleSuccess(message, tables)
    }
}
```

## Performance

The `gosqlx` functions borrow and return pooled tokenizers and parsers themselves. For batches, use `gosqlx.ParseMultiple` or `gosqlx.ValidateMultiple`. If you use the low-level packages, return each object with `defer`, and never `defer` inside a loop.

The [Performance Tuning guide](PERFORMANCE_TUNING.md) covers pools, worker counts, memory limits and profiling.

## Security Best Practices

### 1. Input Validation
```go
func validateSQLInput(sql []byte) error {
    // Size limits
    if len(sql) > maxSQLSize {
        return errors.New("SQL query exceeds size limit")
    }
    
    // UTF-8 validation
    if !utf8.Valid(sql) {
        return errors.New("invalid UTF-8 input")
    }
    
    // Empty input check
    if len(bytes.TrimSpace(sql)) == 0 {
        return errors.New("empty SQL input")
    }
    
    return nil
}
```

### 2. Resource Limits
Set a size limit and a timeout, as in the [production pattern](#production-ready-pattern), and cap how many queries run at once. A buffered channel is enough:

```go
type LimitedProcessor struct {
    processor *SQLProcessor
    slots     chan struct{}
}

func NewLimitedProcessor(p *SQLProcessor, maxConcurrent int) *LimitedProcessor {
    return &LimitedProcessor{processor: p, slots: make(chan struct{}, maxConcurrent)}
}

func (l *LimitedProcessor) Tables(ctx context.Context, sql string) ([]string, error) {
    select {
    case l.slots <- struct{}{}:
        defer func() { <-l.slots }()
    case <-ctx.Done():
        return nil, ctx.Err()
    }
    return l.processor.Tables(ctx, sql)
}
```

### 3. SQL Injection Detection

The security scanner looks for injection patterns in SQL text. Use it as an extra check on SQL your program receives. It does not replace parameterized queries.

```go
import "github.com/ajitpratap0/GoSQLX/pkg/sql/security"

func checkInjection(sql string) error {
    result := security.NewScanner().ScanSQL(sql)
    if result.HasHighOrAbove() {
        return fmt.Errorf("possible SQL injection: %d critical, %d high",
            result.CriticalCount, result.HighCount)
    }
    return nil
}
```

**Detected Patterns:**
- Tautology attacks (`1=1`, `'a'='a'`)
- UNION-based injection
- Time-based blind injection (`SLEEP`, `WAITFOR DELAY`)
- Comment bypass (`--`, `/**/`)
- Dangerous functions (`xp_cmdshell`, `LOAD_FILE`)

## Monitoring & Observability

### 1. Performance Metrics
Turn metrics on once at startup. The tokenizer then records every operation, error and timing:

```go
import "github.com/ajitpratap0/GoSQLX/pkg/metrics"

func init() {
    metrics.Enable()
}

// Stats has JSON tags, so it can be served as it is.
func metricsHandler(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(metrics.GetStats())
}
```

See the [metrics package reference](api/metrics.md) for every field.

### 2. Health Checks
```go
func healthCheck() error {
    if err := gosqlx.Validate("SELECT 1"); err != nil {
        return fmt.Errorf("SQL parser health check failed: %w", err)
    }
    return nil
}
```

### 3. Logging
Log the size, duration and [fingerprint](FEATURE_TOUR.md#fingerprinting) of a query rather than its text, which can hold personal data:

```go
func parseWithLogging(ctx context.Context, logger *slog.Logger, sql string) (*gosqlx.Tree, error) {
    start := time.Now()
    tree, err := gosqlx.ParseTree(ctx, sql)

    attrs := []any{"bytes", len(sql), "duration", time.Since(start)}
    if fp, fpErr := gosqlx.Fingerprint(sql); fpErr == nil {
        attrs = append(attrs, "fingerprint", fp)
    }
    if err != nil {
        logger.ErrorContext(ctx, "SQL parse failed", append(attrs, "code", gosqlx.ErrorCode(err))...)
        return nil, err
    }
    logger.DebugContext(ctx, "SQL parsed", attrs...)
    return tree, nil
}
```

## Deployment Strategies

### 1. Blue-Green Deployment
```yaml
# Kubernetes Blue-Green Example
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gosqlx-service-blue
spec:
  replicas: 3
  selector:
    matchLabels:
      app: gosqlx-service
      version: blue
  template:
    metadata:
      labels:
        app: gosqlx-service
        version: blue
    spec:
      containers:
      - name: gosqlx-service
        image: your-registry/gosqlx-service:v1.0.0
        resources:
          requests:
            memory: "512Mi"
            cpu: "250m"
          limits:
            memory: "2Gi"
            cpu: "1000m"
        env:
        - name: MAX_QUERY_SIZE
          value: "1048576"
        - name: TIMEOUT_SECONDS
          value: "30"
```

### 2. Canary Deployment
```yaml
# Istio Canary Configuration
apiVersion: networking.istio.io/v1alpha3
kind: VirtualService
metadata:
  name: gosqlx-service
spec:
  http:
  - match:
    - headers:
        canary:
          exact: "true"
    route:
    - destination:
        host: gosqlx-service
        subset: v1.1.0
  - route:
    - destination:
        host: gosqlx-service
        subset: v1.0.0
      weight: 90
    - destination:
        host: gosqlx-service
        subset: v1.1.0
      weight: 10
```

### 3. Production Configuration
```go
type ProductionConfig struct {
    MaxQuerySize      int           `env:"MAX_QUERY_SIZE" envDefault:"1048576"`
    TimeoutSeconds    int           `env:"TIMEOUT_SECONDS" envDefault:"30"`
    MaxConcurrency    int           `env:"MAX_CONCURRENCY" envDefault:"1000"`
    MetricsEnabled    bool          `env:"METRICS_ENABLED" envDefault:"true"`
    LogLevel          string        `env:"LOG_LEVEL" envDefault:"info"`
    HealthCheckPort   int           `env:"HEALTH_PORT" envDefault:"8080"`
}
```

## Troubleshooting

### Common Issues

#### 1. Memory Leaks
**Symptom**: Increasing memory usage over time
**Cause**: Usually syntax trees kept in a cache or a global variable
**Solution**: Take a heap profile, and keep the table names or fingerprint instead of the tree

#### 2. Performance Degradation  
**Symptom**: Increasing response times
**Cause**: Larger queries, or more parallel work than there are CPUs
**Solution**: Log query sizes, limit concurrency, and profile

#### 3. High Error Rates
**Symptom**: Many queries are rejected
**Cause**: Invalid SQL, or the wrong dialect
**Solution**: Set the dialect with `gosqlx.WithDialect`, and group failures by error code

### Debugging Tools

- `metrics.GetPoolStats()` shows whether pooled objects are returned.
- `net/http/pprof` on an internal port gives CPU and heap profiles of the running service.
- `gosqlx validate` and `gosqlx parse` on the command line reproduce a single query.

## Support & Maintenance

### Monitoring Checklist
- [ ] Memory usage trending
- [ ] Pool balance
- [ ] Error rate monitoring
- [ ] Response time tracking
- [ ] Resource utilization

### Upgrade Strategy
1. **Test in staging** with production-like load
2. **Validate performance** with profiler tools
3. **Blue-green deployment** for zero downtime
4. **Monitor closely** for 24-48 hours post-deployment
5. **Rollback plan** ready if issues arise

