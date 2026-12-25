# GoSQLX Performance Tuning Guide

How to get the most out of GoSQLX in a Go service: which API to call, how the object pools work, how to process many queries at once, and how to measure your own workload.

This guide does not list throughput figures. For measured numbers with their hardware, Go version and command, see the [benchmarks page](https://gosqlx.dev/benchmarks/). Your queries and machine decide what you will see, so [measure them](#benchmark-your-own-queries).

## Start here

1. Call `gosqlx.Parse` or `gosqlx.Validate`. They borrow and return the tokenizer and parser for you.
2. Reuse work: cache the result for queries you see often instead of parsing them again.
3. For a list of queries, use `gosqlx.ParseMultiple` or `gosqlx.ValidateMultiple`.
4. Set a size limit and a timeout for SQL that comes from users.
5. Profile before you change anything else.

## Choose the right API

| You need | Call | Notes |
|----------|------|-------|
| Yes or no | `gosqlx.Validate` | Releases the syntax tree for you |
| The syntax tree | `gosqlx.Parse` or `gosqlx.ParseTree` | Release the tree when you are done with it to reuse its memory |
| Many queries | `gosqlx.ParseMultiple`, `gosqlx.ValidateMultiple` | Borrow one tokenizer and one parser for the whole list |
| Tokens only | `tokenizer.Tokenize` | Does not check SQL syntax |
| A key for grouping queries | `gosqlx.Fingerprint` | Works on tokens, so it is cheaper than parsing. It does not check syntax |

If you already hold the SQL as a `string`, `TokenizeString` avoids the copy that `Tokenize` makes from a byte slice.

## Object Pool Optimization

Tokenizers, parsers and syntax trees come from `sync.Pool`, so a busy program reuses them instead of allocating new ones. The high-level `gosqlx` functions handle the tokenizer and parser. If you use the low-level packages, return each object yourself:

```go
func parseOne(sql string) error {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.TokenizeString(sql)
    if err != nil {
        return err
    }

    p := parser.GetParser()
    defer parser.PutParser(p)

    tree, err := p.ParseFromModelTokens(tokens)
    if err != nil {
        return err
    }
    defer ast.ReleaseAST(tree)

    fmt.Println(len(tree.Statements))
    return nil
}
```

Rules to follow:

- **Return objects on every path.** `defer` right after the `Get` call covers early returns and panics.
- **Do not `defer` inside a loop.** The calls run when the function ends, so every tokenizer stays borrowed until then. Move the loop body into a function, as above.
- **Do not use an object after returning it.** This includes nodes of a tree passed to `ast.ReleaseAST`. Copy the strings you need first.
- **Do not share one tokenizer or parser between goroutines.** Each goroutine borrows its own.

Forgetting to return an object is not a permanent leak, because the garbage collector frees it. You lose the reuse, so allocations and GC work go up.

### Check that objects are returned

```go
metrics.Enable()

// ... run your workload, then wait for it to finish ...

for name, pool := range metrics.GetPoolStats() {
    fmt.Printf("%s: %d borrowed, %d returned, %d still out\n",
        name, pool.Gets, pool.Puts, pool.Active())
}
```

`Active` should be back at zero when no work is running. If `tokenizer` or `parser` stays above zero, look for a missing `Put`. For `ast`, it counts trees you have not released.

## Process queries concurrently

Every `gosqlx` function is safe to call from many goroutines. Parsing is CPU work, so start with one worker per CPU that Go may use. More workers than that only help when each one also waits for something, such as a database.

```go
package main

import (
    "fmt"
    "runtime"
    "sync"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// validateAll returns one error (or nil) for each query, in the same order.
func validateAll(queries []string) []error {
    results := make([]error, len(queries))
    next := make(chan int)

    var wg sync.WaitGroup
    for range runtime.GOMAXPROCS(0) {
        wg.Go(func() {
            for i := range next {
                results[i] = gosqlx.Validate(queries[i])
            }
        })
    }
    for i := range queries {
        next <- i
    }
    close(next)
    wg.Wait()
    return results
}

func main() {
    queries := []string{"SELECT 1", "SELECT * FROM users WHERE id = 1", "SELECT FROM WHERE"}
    for i, err := range validateAll(queries) {
        fmt.Printf("%d valid=%t\n", i, err == nil)
    }
}
```

## Control memory

- **Limit input size.** Check `len(sql)` first, or read with `gosqlx.ParseReader` and `gosqlx.WithMaxBytes`. The tokenizer has its own limits of 10 MB and one million tokens.
- **Set a timeout.** Use `gosqlx.ParseWithTimeout`, or `gosqlx.ParseTree` with a context.
- **Do not keep syntax trees you no longer need.** A tree is much larger than its SQL. Keep the table names or the fingerprint instead.
- **Release large trees** with `ast.ReleaseAST` or `Tree.Release` in long batch jobs.
- **Give the garbage collector room.** A small service that parses a lot can spend noticeable time in GC. A higher `GOGC` together with `GOMEMLIMIT` trades memory for CPU. The hosted GoSQLX MCP server uses `GOGC=400`; measure before you copy that.

## Profile your application

Write a benchmark around your own queries and let `go test` collect the profiles:

```bash
go test -run '^$' -bench BenchmarkMyQueries -cpuprofile cpu.prof -memprofile mem.prof
go tool pprof -top cpu.prof
go tool pprof -top -sample_index=alloc_space mem.prof
```

To profile a program directly:

```go
package main

import (
    "log"
    "os"
    "runtime/pprof"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    f, err := os.Create("cpu.prof")
    if err != nil {
        log.Fatal(err)
    }
    defer f.Close()

    if err := pprof.StartCPUProfile(f); err != nil {
        log.Fatal(err)
    }
    defer pprof.StopCPUProfile()

    for range 100_000 {
        if err := gosqlx.Validate("SELECT id, name FROM users WHERE active = true"); err != nil {
            log.Print(err)
            return
        }
    }
}
```

In a running service, import `net/http/pprof` on an internal port and use `go tool pprof http://localhost:6060/debug/pprof/profile`. On macOS, use CPU profiles for the shape of the call tree only; [Architecture](ARCHITECTURE.md#profiling-on-macos) explains why.

## Benchmark your own queries

```go
func BenchmarkMyQueries(b *testing.B) {
    sql := "SELECT id, name FROM users WHERE active = true"
    b.ReportAllocs()
    for b.Loop() {
        if err := gosqlx.Validate(sql); err != nil {
            b.Fatal(err)
        }
    }
}
```

Run it several times and compare with [benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat), because single runs vary:

```bash
go test -run '^$' -bench BenchmarkMyQueries -count 10 > before.txt
# make your change
go test -run '^$' -bench BenchmarkMyQueries -count 10 > after.txt
benchstat before.txt after.txt
```

Run benchmarks without `-race`, which slows the code several times over. Run your normal tests with it.

## Performance Regression Testing

This section is for contributors to GoSQLX.

Pull requests are judged by the interleaved A/B gate (`task bench:gate`) and by the allocation baselines (`task bench:baseline`). [Performance Methodology](PERFORMANCE_METHODOLOGY.md) covers the thresholds, how to update baselines and how to compare two commits.

`TestPerformanceRegression` and `performance_baselines.json` are a smoke test with wide tolerances:

```bash
go test -v ./pkg/sql/parser/ -run TestPerformanceRegression
```

It only catches very large regressions. Do not tune against it, raise its tolerance or rewrite its baseline to make it pass.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Slower than the benchmarks page | Is the race detector on? Are you measuring your own I/O too? The figures there state which stage they measure |
| Allocations are high | `metrics.GetPoolStats()` for objects that are not returned, and `defer` inside loops |
| Memory grows | Syntax trees held in a cache or a global. Take a heap profile and look at what holds them |
| More workers do not help | You are at the CPU limit, or in a container with a CPU quota. Check `runtime.GOMAXPROCS(0)` |
| A few requests are slow | Very large queries. Log the size with the duration, then set a limit |

For editor performance, see the [LSP Guide](LSP_GUIDE.md#performance).
