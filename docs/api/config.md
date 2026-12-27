# config package

The configuration model shared by the LSP server, the VS Code extension and Go programs.

Import path: `github.com/ajitpratap0/GoSQLX/pkg/config` ([pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/config))

Part of the [GoSQLX API reference](../API_REFERENCE.md).

This package reads YAML and JSON files, environment variables and LSP settings into one `Config`. For the `.gosqlx.yml` file that the command line reads, see [Configuration](../CONFIGURATION.md). Lint rules have their own configuration package, `pkg/linter/config`, described in [Linting Rules](../LINTING_RULES.md#configuration).

## Types

### `Config`
```go
type Config struct {
    Format     FormatConfig
    Validation ValidationConfig
    Output     OutputConfig
    Analyze    AnalyzeConfig
    LSP        LSPConfig
    Server     ServerConfig
    Source     string // Where the configuration came from
}
```

Booleans are `*bool`, so "not set" (nil) differs from "set to false" when configurations are merged. Use `config.Bool(true)` to set one and `config.BoolValue(p)` to read one.

### `FormatConfig`
```go
type FormatConfig struct {
    Indent            int   // Spaces per level (default: 2)
    UppercaseKeywords *bool // Default: true
    MaxLineLength     int   // Default: 120
    Compact           *bool // Default: false
}
```

### `ValidationConfig`
```go
type ValidationConfig struct {
    Dialect    string         // Any name from keywords.DialectNames() (default: "postgresql")
    StrictMode *bool          // Default: false
    Recursive  *bool          // Default: false
    Pattern    string         // File pattern for recursive validation (default: "*.sql")
    Security   SecurityConfig // MaxFileSize in bytes (default: 10 MB)
}
```

### `OutputConfig`
```go
type OutputConfig struct {
    Format  string // text, json or yaml (default: "text")
    Verbose *bool  // Default: false
}
```

### `AnalyzeConfig`
```go
type AnalyzeConfig struct {
    Security    *bool
    Performance *bool
    Complexity  *bool
    All         *bool
}
```

### `LSPConfig`
```go
type LSPConfig struct {
    RateLimitRequests int           // Default: 100 per window
    RateLimitWindow   time.Duration // Default: 1s
    RequestTimeout    time.Duration // Default: 30s
    MaxDocumentSize   int           // Default: 1 MB
    MaxContentLength  int           // Default: 10 MB
    TraceServer       string        // off, messages or verbose (default: "off")
}
```

### `ServerConfig`
```go
type ServerConfig struct {
    LogLevel        string        // debug, info, warn or error (default: "info")
    LogFile         string        // Empty for stderr
    MetricsEnabled  *bool         // Default: true
    ShutdownTimeout time.Duration // Default: 5s
}
```

## Loading

### `LoadWithDefaults(configFile string, useEnv bool) (*Config, error)`
Start from the defaults, apply the file, then apply `GOSQLX_*` environment variables, and validate the result. This is the function most programs need.

```go
cfg, err := config.LoadWithDefaults("gosqlx.yaml", true)
if err != nil {
    log.Fatal(err)
}
fmt.Println(cfg.Validation.Dialect)
```

### `LoadFromFile(path string) (*Config, error)`
Load one YAML or JSON file, chosen by its extension.

### `LoadFromFiles(searchPaths []string) (*Config, error)`
Return the first configuration that loads from the given paths. `GetDefaultConfigPaths()` returns the usual ones: the current directory, `~/.config/gosqlx/` and `/etc/gosqlx/`.

### `LoadFromEnvironment(prefix string) (*Config, error)`
Load the values set in environment variables, such as `GOSQLX_FORMAT_INDENT` for the prefix `GOSQLX_`.

```go
cfg, err := config.LoadFromEnvironment("GOSQLX_")
```

### `LoadFromFileCached(path string) (*Config, error)`
Like `LoadFromFile`, but returns the cached configuration until the file changes. The cache is safe for concurrent use.

### `DefaultConfig() *Config`
Return a configuration with every default filled in.

## Combining and checking

### `Merge(configs ...*Config) *Config`
Merge configurations. Later ones win, and values they leave unset do not override earlier ones.

### `(c *Config) Validate() error`
Report invalid values, such as an unknown dialect.

### `(c *Config) Clone() *Config`
Copy a configuration before changing it.

## Example file

```yaml
# gosqlx.yaml
format:
  indent: 4
  uppercase_keywords: true
validation:
  dialect: mysql
  pattern: "*.sql"
output:
  format: json
```
