# Configuration Guide


GoSQLX provides a comprehensive configuration system through YAML configuration files.

## Quick Start

```bash
# Create .gosqlx.yml in your project root
gosqlx config init

# Validate your configuration
gosqlx config validate

# View your current configuration
gosqlx config show
```

### Example Configuration

```yaml
format:
  indent: 2
  uppercase_keywords: true
  max_line_length: 100

validate:
  dialect: postgresql
  strict_mode: false

output:
  format: auto
  verbose: false

analyze:
  security: true
  performance: true
  complexity: true

rules:
  L005:
    params:
      max_length: 120

ignore:
  - "migrations/*.sql"
```

---

## Configuration Schema

### Complete Structure

```yaml
format:
  indent: <int>                 # Indentation size (0-8)
  uppercase_keywords: <bool>    # Convert keywords to uppercase
  max_line_length: <int>        # Break longer lines (0-500, 0 = no limit)
  compact: <bool>               # Use compact formatting

validate:
  dialect: <string>             # SQL dialect
  strict_mode: <bool>           # Enable strict validation
  params: <bool>                # Read ?, :name, %s and %(name)s in every dialect
  jinja: <bool>                 # Read Jinja and dbt templates
  recursive: <bool>             # Recursively process directories
  pattern: <string>             # File pattern for recursive processing
  security:
    max_file_size: <int>        # Maximum SQL file size in bytes, up to 10485760

output:
  format: <string>              # Output format
  verbose: <bool>               # Enable verbose output

analyze:
  security: <bool>              # Enable security analysis
  performance: <bool>           # Enable performance analysis
  complexity: <bool>            # Enable complexity analysis
  all: <bool>                   # Enable all analysis features

rules:                          # Lint settings per rule, L001 to L030
  <rule ID>:
    enabled: <bool>             # Add the rule to the profile, or remove it
    severity: <string>          # error, warning or info
    params: <map>               # Settings of the rule, such as max_length for L005

ignore: <list of globs>         # Files that are not linted
default_severity: <string>      # Severity of the rules that do not set one
```

---

## Configuration Locations & Precedence

GoSQLX reads one configuration file, the first one it finds:

1. **Environment**: the file `GOSQLX_CONFIG` names. It is an error if that file is missing or invalid
2. **Current Directory**: `.gosqlx.yml`
3. **Home Directory**: `~/.gosqlx.yml`
4. **System-wide**: `/etc/gosqlx.yml`

Files are not merged. CLI flags override the file, and built-in defaults fill in what the file does not set.

---

## Default Values

### Format Configuration

| Option | Default | Type | Range |
|--------|---------|------|-------|
| `format.indent` | `2` | int | 0-8 |
| `format.uppercase_keywords` | `true` | bool | - |
| `format.max_line_length` | `0` | int | 0-500 |
| `format.compact` | `false` | bool | - |

### Validation Configuration

| Option | Default | Type | Options |
|--------|---------|------|---------|
| `validate.dialect` | none | string | generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb |
| `validate.strict_mode` | `false` | bool | - |
| `validate.params` | `false` | bool | - |
| `validate.jinja` | `false` | bool | - |
| `validate.recursive` | `false` | bool | - |
| `validate.pattern` | `*.sql` | string | Any glob pattern |
| `validate.security.max_file_size` | `10485760` | int | Bytes (10 MiB maximum) |

### Output Configuration

| Option | Default | Type | Options |
|--------|---------|------|---------|
| `output.format` | `auto` | string | json, yaml, table, tree, auto |
| `output.verbose` | `false` | bool | - |

### Analyze Configuration

| Option | Default | Type | Purpose |
|--------|---------|------|---------|
| `analyze.security` | `true` | bool | Show the security part |
| `analyze.performance` | `true` | bool | Show the performance part |
| `analyze.complexity` | `true` | bool | Show the complexity metrics |
| `analyze.all` | `false` | bool | Show every part, also those set to `false` |

---

## Configuration Options

### Format Options

#### `format.indent`

Number of spaces for indentation.

- **Range**: 0-8
- **Default**: 2

```yaml
format:
  indent: 4  # Use 4 spaces
```

#### `format.uppercase_keywords`

Convert SQL keywords to uppercase.

```yaml
format:
  uppercase_keywords: true  # SELECT, FROM, WHERE
  # or
  uppercase_keywords: false  # select, from, where
```

#### `format.max_line_length`

Break lines longer than this after a comma or before `AND` / `OR`. A line with
no such place stays long. The CLI in v1.20.0 and earlier ignores this setting.

- **Range**: 0-500 (0 = no limit)
- **Default**: 0

```yaml
format:
  max_line_length: 120
```

#### `format.compact`

Use compact formatting with minimal whitespace.

```yaml
format:
  compact: true
```

### Validation Options

#### `validate.dialect`

SQL dialect for validation.

**Options**: `generic`, `postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`, `clickhouse`, `duckdb`

```yaml
validate:
  dialect: mysql
```

#### `validate.strict_mode`

Fail (exit 1) when a statement was accepted but not fully checked, the same as `validate --strict`. It does not reject non-standard SQL.

```yaml
validate:
  strict_mode: true
```

#### `validate.params`

Read the parameters that applications write in their SQL (`?`, `:name`, `%s`, `%(name)s`) in every dialect and keep them as written. `validate`, `format`, `lint`, `parse`, `analyze` and `watch` apply it; `--params` and `--params=false` override it for one run. See [Application Parameters](CLI_GUIDE.md#application-parameters).

```yaml
validate:
  params: true
```

#### `validate.jinja`

Read SQL files that hold Jinja, such as dbt models, and keep every `{{ }}`, `{% %}` and `{# #}` as written. `validate`, `format`, `lint` and `watch` apply it; `--jinja` and `--jinja=false` override it for one run. See [Jinja and dbt Templates](CLI_GUIDE.md#jinja-and-dbt-templates).

```yaml
validate:
  jinja: true
```

#### `validate.recursive`

Recursively process directories.

```yaml
validate:
  recursive: true
  pattern: "*.sql"  # Matched against each file name while walking directories recursively
                    # ("**" is not supported here; a pattern like "**/*.sql" matches no files)
```

#### `validate.security.max_file_size`

This setting limits each SQL file read by the CLI. The default and maximum are 10 MiB (10,485,760 bytes). Use a smaller positive value to lower the limit. Zero restores the default, larger values are capped at 10 MiB, and negative values are configuration errors. Inline SQL and standard input keep their own limits.

The CLI in v1.20.0 and earlier ignores this setting and always uses the 10 MiB limit.

The following configuration limits each file to 1 MiB.

```yaml
validate:
  security:
    max_file_size: 1048576
```

### Output Options

#### `output.format`

Output format for results.

**Options**: `json`, `yaml`, `table`, `tree`, `auto`

```yaml
output:
  format: json  # For CI/CD pipelines
```

#### `output.verbose`

Enable verbose output.

```yaml
output:
  verbose: true
```

### Lint Options

`rules`, `ignore` and `default_severity` apply to `gosqlx lint`, `gosqlx action` and the editors. [Linting Rules](LINTING_RULES.md#configuration) describes them and lists the parameters of each rule.

```yaml
rules:
  L007:
    params:
      case: lower
  L011:
    enabled: true     # check DELETE without WHERE in the core profile too
ignore:
  - "vendor/**"
```

### Analyze Options

```yaml
analyze:
  security: true     # SQL injection detection
  performance: true  # Optimization suggestions
  complexity: true   # Complexity metrics
  all: true          # Enable all (overrides above)
```

---

## CLI Commands

### Initialize Configuration

```bash
# Create .gosqlx.yml in current directory
gosqlx config init

# Create in specific location
gosqlx config init --path ~/.gosqlx.yml
```

### Validate Configuration

```bash
# Validate from default locations
gosqlx config validate

# Validate specific file
gosqlx config validate --file .gosqlx.yml
```

### Show Configuration

```bash
# Show current configuration (YAML)
gosqlx config show

# Show as JSON
gosqlx config show --format json
```

---

## Usage Examples

### Example 1: Minimal Development

```yaml
format:
  indent: 2

validate:
  dialect: postgresql
```

### Example 2: Team Configuration

```yaml
format:
  indent: 2
  uppercase_keywords: true
  max_line_length: 100

validate:
  dialect: postgresql
  strict_mode: false

output:
  format: table
```

### Example 3: CI/CD Pipeline

```yaml
format:
  indent: 2
  uppercase_keywords: true

validate:
  dialect: postgresql
  strict_mode: true

output:
  format: json
  verbose: false

analyze:
  all: true
```

### Example 4: Personal Preferences

Store in `~/.gosqlx.yml`:

```yaml
format:
  indent: 4
  uppercase_keywords: false
  compact: true

output:
  verbose: true
```

### Example 5: Enterprise MySQL

```yaml
format:
  indent: 4
  uppercase_keywords: true
  max_line_length: 120

validate:
  dialect: mysql
  strict_mode: true
  recursive: true
  pattern: "*.sql"

output:
  format: json

analyze:
  all: true
```

---

## Validation Rules

### Format Validation

| Option | Rule | Error |
|--------|------|-------|
| `indent` | 0-8 | "format.indent must be between 0 and 8" |
| `max_line_length` | 0-500 | "format.max_line_length must be between 0 and 500" |

### Dialect Validation

Valid values: `generic`, `postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`, `clickhouse`, `duckdb`

### Lint Validation

A severity must be `error`, `warning` or `info`, and a rule ID one of `L001` to `L030`. Other values have no effect and are warnings, as is an unknown parameter. A parameter value the rule cannot use is an error, for example "rules.L005.params: max_length must be a whole number of at least 1, got wide".

### Output Format Validation

Valid values: `json`, `yaml`, `table`, `tree`, `auto`

### Errors and Warnings

A configuration file that cannot be read, is not valid YAML, gives a known key
a value of the wrong type, or breaks one of the rules above is an error: the
command names the file and exits 1.

A key the configuration does not define, such as a misspelled section
(`validation:` instead of `validate:`) or a top-level `dialect:` (the setting is
`validate.dialect`), is ignored. The command prints a warning on stderr naming
the file, the key and its line, and its exit status is unchanged:

```text
warning: .gosqlx.yml: unknown configuration key dialect (line 1) ignored
```

---

## Troubleshooting

### Configuration File Not Found

```bash
# Show which config is being used
gosqlx config show

# Validate your config file
gosqlx config validate --file .gosqlx.yml
```

### YAML Syntax Error

Common mistakes:

```yaml
# Wrong - unquoted glob characters can be parsed as YAML syntax
validate:
  pattern: *.sql  # Error! (a leading * is a YAML alias)

# Right - with quotes
validate:
  pattern: "*.sql"  # Correct

# Wrong - inconsistent indentation
format:
  indent: 2
 uppercase_keywords: true  # Error!

# Right - consistent indentation
format:
  indent: 2
  uppercase_keywords: true
```

### CLI Flags Not Overriding

CLI flags should always take highest priority:

```bash
# Override config file settings
gosqlx format --indent=4 --uppercase=false query.sql

# The config file itself is discovered automatically (see "Configuration
# Locations & Precedence"); format has no --config flag. To use a different file, place it
# as .gosqlx.yml in the directory you run the command from.
# `gosqlx config validate --file ~/custom-config.yml` checks any file.
```

---

## Best Practices

### 1. Project Configuration

Store `.gosqlx.yml` in project root and commit to git:

```bash
gosqlx config init
git add .gosqlx.yml
git commit -m "chore: add GoSQLX configuration"
```

### 2. Minimal Configuration

Only specify settings that differ from defaults:

```yaml
# Good - minimal
format:
  indent: 4

validate:
  dialect: mysql
```

### 3. Comment Your Configuration

```yaml
# Team uses 2-space indentation
format:
  indent: 2

# Target PostgreSQL for production
validate:
  dialect: postgresql
  strict_mode: true  # Enforce strict validation in CI/CD
```

### 4. Validate Before Committing

```bash
gosqlx config validate
gosqlx config show
git add .gosqlx.yml
git commit -m "config: update GoSQLX settings"
```

---

## Related Documentation

- [CLI Guide](CLI_GUIDE.md) - Complete CLI reference
- [Linting Rules](LINTING_RULES.md) - Linting rules reference
- [API Reference](API_REFERENCE.md) - Full API documentation

---

## MCP Server Environment Variables

The `gosqlx-mcp` server is configured exclusively via environment variables. No YAML config file is used or read. All variables are optional with safe defaults for local development.

| Variable | Default | Type | Validation |
|----------|---------|------|-----------|
| `GOSQLX_MCP_HOST` | `127.0.0.1` | string | Any valid bind address |
| `GOSQLX_MCP_PORT` | `8080` | integer | 1–65535 |
| `GOSQLX_MCP_AUTH_TOKEN` | *(empty)* | string | Empty = auth disabled; whitespace-trimmed |

### Examples

```bash
# Local development (all defaults)
gosqlx-mcp

# Custom port
GOSQLX_MCP_PORT=9090 gosqlx-mcp

# Expose to network with auth
GOSQLX_MCP_HOST=0.0.0.0 GOSQLX_MCP_PORT=8080 GOSQLX_MCP_AUTH_TOKEN=my-secret gosqlx-mcp
```

### Notes

- `GOSQLX_MCP_AUTH_TOKEN` enables bearer token authentication. When set, all requests must include `Authorization: Bearer <token>`.
- `GOSQLX_MCP_PORT` rejects out-of-range or non-integer values at startup with a descriptive error.
- MCP server configuration is independent of `.gosqlx.yml` - the YAML config file is not read by `gosqlx-mcp`.

See [MCP Server Guide](MCP_GUIDE.md) for the full startup and auth reference.
