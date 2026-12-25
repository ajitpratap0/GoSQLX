# metrics package

Production counters and timings for tokenizer and parser operations.

Import path: `github.com/ajitpratap0/GoSQLX/pkg/metrics` ([pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/metrics))

Part of the [GoSQLX API reference](../API_REFERENCE.md).

Collection is off by default. Once it is on, the tokenizer records its operations, errors, timings and pool use, and `GetPoolStats` counts borrowed and returned tokenizers, parsers and ASTs. GoSQLX does not record parse operations itself: call `RecordParse` around your parse calls to fill the parser statistics. Every function here is safe for concurrent use.

## Configuration

### `Enable()`
Start collecting.

```go
metrics.Enable()
defer metrics.Disable()
```

Call `Enable` before the work you want measured. Operations performed while metrics are disabled are not counted later.

### `Disable()`
Stop collecting.

### `IsEnabled() bool`
Check whether metrics are being collected.

### `Reset()`
Set every counter back to zero. Collection stays on or off as it was.

## Reading metrics

### `GetStats() Stats`
Return a snapshot of the current statistics. All values are zero while metrics are disabled, so read them before calling `Disable`.

```go
stats := metrics.GetStats()
fmt.Printf("Tokenized %d queries, %d failed\n", stats.TokenizeOperations, stats.TokenizeErrors)
fmt.Printf("Average time: %v\n", stats.AverageTokenizeDuration)
```

### `Stats`
```go
type Stats struct {
    // Tokenizer
    TokenizeOperations          int64
    TokenizeErrors              int64
    TokenizeErrorRate           float64
    AverageTokenizeDuration     time.Duration
    TokenizeOperationsPerSecond float64

    // Parser, filled by RecordParse
    ParseOperations          int64
    ParseErrors              int64
    ParseErrorRate           float64
    StatementsCreated        int64
    AverageParseDuration     time.Duration
    ParseOperationsPerSecond float64

    // Tokenizer pool; balance is gets minus puts
    PoolGets     int64
    PoolPuts     int64
    PoolBalance  int64
    PoolMissRate float64

    // Query sizes in bytes
    MinQuerySize        int64
    MaxQuerySize        int64
    AverageQuerySize    float64
    TotalBytesProcessed int64

    Uptime            time.Duration
    LastOperationTime time.Time
    ErrorsByType      map[string]int64
}
```

The struct also has AST, statement and expression pool counters. GoSQLX does not fill those; use `GetPoolStats` for the AST pool. Error rates and `PoolMissRate` are fractions between 0 and 1. `Stats` has JSON tags, so it can be returned from a health or metrics endpoint as it is.

### `GetPoolStats() map[string]PoolStat`
Return counters by pool name. The names `tokenizer`, `parser` and `ast` are always present.

### `PoolStat`
```go
type PoolStat struct {
    Gets int64
    Puts int64
}
```

### `(s PoolStat) Active() int64`
Estimate how many objects are borrowed at the moment (gets minus puts).

### `ResetPoolStats()`
Set the named pool counters back to zero.

## Recording

### `RecordParse(duration time.Duration, statementCount int, err error)`
Record one parse. It does nothing while metrics are disabled.

```go
start := time.Now()
tree, err := gosqlx.Parse(sql)
statements := 0
if err == nil {
    statements = len(tree.Statements)
}
metrics.RecordParse(time.Since(start), statements, err)
```

### `RecordTokenization(duration time.Duration, querySize int, err error)`
Record one tokenization. The GoSQLX tokenizer already calls this.
