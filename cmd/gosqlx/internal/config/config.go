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

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	lintconfig "github.com/ajitpratap0/GoSQLX/pkg/linter/config"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Config represents the complete GoSQLX CLI configuration.
//
// Configuration files use YAML format and are loaded from:
//  1. Current directory: .gosqlx.yml
//  2. Home directory: ~/.gosqlx.yml
//  3. System: /etc/gosqlx.yml
//
// CLI flags always override configuration file settings.
//
// Example configuration file:
//
//	format:
//	  indent: 2
//	  uppercase_keywords: true
//	  max_line_length: 80
//	  compact: false
//
//	validate:
//	  dialect: postgresql
//	  strict_mode: false
//	  recursive: false
//	  pattern: "*.sql"
//	  security:
//	    max_file_size: 10485760
//
//	output:
//	  format: auto
//	  verbose: false
//
//	analyze:
//	  security: true
//	  performance: true
//	  complexity: true
//	  all: false
//
//	rules:
//	  L005:
//	    params:
//	      max_length: 120
//	ignore:
//	  - "vendor/**"
//	default_severity: warning
type Config struct {
	Format     FormatConfig     `yaml:"format"`
	Validation ValidationConfig `yaml:"validate"`
	Output     OutputConfig     `yaml:"output"`
	Analyze    AnalyzeConfig    `yaml:"analyze"`

	// Lint settings, documented in pkg/linter/config. LintSettings returns
	// them in the form that package applies.
	Rules           map[string]lintconfig.RuleConfig `yaml:"rules,omitempty"`
	Ignore          []string                         `yaml:"ignore,omitempty"`
	DefaultSeverity string                           `yaml:"default_severity,omitempty"`

	// path is the file the configuration was read from; ignore patterns also
	// match relative to its directory.
	path string
}

// LintSettings returns the rules, ignore and default_severity settings.
func (c *Config) LintSettings() *lintconfig.Config {
	return &lintconfig.Config{Rules: c.Rules, Ignore: c.Ignore, DefaultSeverity: c.DefaultSeverity, Path: c.path}
}

// FormatConfig holds SQL formatting options.
//
// Controls how SQL is formatted by the format command.
//
// Fields:
//   - Indent: Number of spaces for indentation (0-8, default: 2)
//   - UppercaseKeywords: Convert SQL keywords to uppercase (default: true)
//   - MaxLineLength: Longest line of formatted SQL (0-500, default: 0 = no limit)
//   - Compact: Use compact format with minimal whitespace (default: false)
type FormatConfig struct {
	Indent            int  `yaml:"indent"`
	UppercaseKeywords bool `yaml:"uppercase_keywords"`
	MaxLineLength     int  `yaml:"max_line_length"`
	Compact           bool `yaml:"compact"`
}

// ValidationConfig holds SQL validation options.
//
// Controls validation behavior including dialect selection and security limits.
//
// Fields:
//   - Dialect: SQL dialect for validation (any name from keywords.DialectNames())
//   - StrictMode: Enable strict validation rules (default: false)
//   - Params: Read application parameters (?, :name, %s, %(name)s) in every
//     dialect; every command that parses SQL applies it (default: false)
//   - Recursive: Recursively process directories (default: false)
//   - Pattern: File pattern for recursive processing (default: "*.sql")
//   - Security: Security-related limits (file size, etc.)
type ValidationConfig struct {
	Dialect    string         `yaml:"dialect"`
	StrictMode bool           `yaml:"strict_mode"`
	Params     bool           `yaml:"params"`
	Jinja      bool           `yaml:"jinja"`
	Recursive  bool           `yaml:"recursive"`
	Pattern    string         `yaml:"pattern"`
	Security   SecurityConfig `yaml:"security"`
}

// SecurityConfig holds security-related limits for file operations.
//
// Prevents resource exhaustion and security vulnerabilities.
//
// Fields:
//   - MaxFileSize: Maximum size in bytes of a SQL file a command reads
//     (default and highest limit: 10MB; 0 means the default). Inline SQL and stdin have their own
//     fixed 10MB limit.
//
// Example:
//
//	security:
//	  max_file_size: 5242880  # 5MB
type SecurityConfig struct {
	MaxFileSize int64 `yaml:"max_file_size"` // Maximum file size in bytes
}

// OutputConfig holds output formatting options.
//
// Controls output format and verbosity for all commands.
//
// Fields:
//   - Format: Output format (json, yaml, table, tree, auto) (default: auto)
//   - Verbose: Enable detailed output for debugging (default: false)
type OutputConfig struct {
	Format  string `yaml:"format"` // json, yaml, table
	Verbose bool   `yaml:"verbose"`
}

// AnalyzeConfig holds SQL analysis options.
//
// Controls which analysis features are enabled by default.
//
// Fields:
//   - Security: Perform security vulnerability analysis (default: true)
//   - Performance: Perform performance analysis (default: true)
//   - Complexity: Calculate complexity metrics (default: true)
//   - All: Enable comprehensive analysis (default: false)
type AnalyzeConfig struct {
	Security    bool `yaml:"security"`
	Performance bool `yaml:"performance"`
	Complexity  bool `yaml:"complexity"`
	All         bool `yaml:"all"`
}

// DefaultConfig returns a configuration with sensible defaults.
//
// This function creates a Config instance with production-ready defaults
// suitable for most use cases. These defaults balance performance, code quality,
// and compatibility.
//
// Default values:
//   - Format: 2-space indentation, uppercase keywords, 80-char line length
//   - Validation: PostgreSQL dialect, non-strict mode, *.sql pattern
//   - Security: 10MB max file size
//   - Output: Auto format selection, non-verbose
//   - Analysis: All features enabled except comprehensive mode
//
// Returns:
//   - *Config with default values initialized
//
// Usage:
//
//	cfg := config.DefaultConfig()
//	cfg.Format.Indent = 4  // Customize as needed
//	cfg.Save(".gosqlx.yml")
func DefaultConfig() *Config {
	return &Config{
		Format: FormatConfig{
			Indent:            2,
			UppercaseKeywords: true,
			MaxLineLength:     0,
			Compact:           false,
		},
		Validation: ValidationConfig{
			Dialect:    "",
			StrictMode: false,
			Recursive:  false,
			Pattern:    "*.sql",
			Security: SecurityConfig{
				MaxFileSize: 10 * 1024 * 1024, // 10MB default
			},
		},
		Output: OutputConfig{
			Format:  "auto",
			Verbose: false,
		},
		Analyze: AnalyzeConfig{
			Security:    true,
			Performance: true,
			Complexity:  true,
			All:         false,
		},
	}
}

// Load reads a configuration file from the specified path.
//
// This function loads and parses a YAML configuration file, validates the
// configuration values, and returns a Config instance.
//
// The path is automatically expanded if it starts with ~ (home directory).
//
// Parameters:
//   - path: File path to the configuration file (absolute or relative)
//
// Returns:
//   - *Config: Loaded and validated configuration
//   - error: File reading, parsing, or validation error
//
// Possible errors:
//   - File not found or inaccessible
//   - Invalid YAML syntax, or a value of the wrong type for a known key
//   - Configuration validation failure (invalid values)
//   - Home directory lookup failure (for ~ expansion)
//
// Keys the configuration does not define are not errors: they are ignored and
// each is reported as a warning on os.Stderr. Load keeps no state between
// calls; use LoadWith to choose the writer and to report a file only once
// across several loads.
//
// Example:
//
//	cfg, err := config.Load(".gosqlx.yml")
//	if err != nil {
//	    log.Fatalf("Failed to load config: %v", err)
//	}
//	fmt.Printf("Using dialect: %s\n", cfg.Validation.Dialect)
func Load(path string) (*Config, error) {
	return LoadWith(path, NewWarnings(os.Stderr))
}

// LoadWith is Load that reports unknown keys to warn instead of os.Stderr. A
// nil warn discards the warnings. Passing the same Warnings to several calls
// reports each file once across them; the CLI creates one per command run.
func LoadWith(path string, warn *Warnings) (*Config, error) {
	// Expand home directory if present
	if len(path) > 0 && path[0] == '~' {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}
		path = filepath.Join(home, path[1:])
	}

	// G304: Path is either from filepath.Join or user config, acceptable risk
	data, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	config, unknown, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file %s: %w", path, err)
	}
	// Unknown keys are ignored, as they always were, so an existing file
	// keeps working; a warning names each one so that a misspelled section
	// (validation: instead of validate:) does not go unnoticed.
	config.path = path
	settingWarnings, err := config.LintSettings().Validate()
	if err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	for i, key := range unknown {
		unknown[i] = fmt.Sprintf("unknown configuration key %s ignored", key)
	}
	warn.report(path, append(unknown, settingWarnings...))

	// Validate configuration values after unmarshaling
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return config, nil
}

// decode parses a configuration file over the defaults. Malformed YAML and
// values of the wrong type for a known key are errors. Keys the configuration
// does not define are returned as dotted paths with their line numbers, for
// example "validation (line 1)". An empty file keeps the defaults.
func decode(data []byte) (*Config, []string, error) {
	config := DefaultConfig()
	var root yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return config, nil, nil
		}
		return nil, nil, err
	}
	if err := root.Decode(config); err != nil {
		return nil, nil, err
	}
	var unknown []string
	if len(root.Content) > 0 {
		unknown = collectUnknownKeys(root.Content[0], reflect.TypeOf(*config), "", unknown)
	}
	return config, unknown, nil
}

// collectUnknownKeys walks a node alongside the type it decodes into and
// appends every mapping key that has no matching yaml field. It looks through
// pointers and descends into the elements of slices, arrays and maps, so a
// struct reached through any of them is checked too; map keys themselves are
// data, not configuration keys, and are never reported.
func collectUnknownKeys(node *yaml.Node, typ reflect.Type, prefix string, unknown []string) []string {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch typ.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return unknown
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, val := node.Content[i], node.Content[i+1]
			if isMergeKey(key) {
				unknown = collectMerged(val, typ, prefix, unknown)
				continue
			}
			name := prefix + key.Value
			field, ok := yamlField(typ, key.Value)
			if !ok {
				unknown = append(unknown, fmt.Sprintf("%s (line %d)", name, key.Line))
				continue
			}
			unknown = collectUnknownKeys(val, field.Type, name+".", unknown)
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return unknown
		}
		for i, elem := range node.Content {
			unknown = collectUnknownKeys(elem, typ.Elem(), fmt.Sprintf("%s[%d].", strings.TrimSuffix(prefix, "."), i), unknown)
		}
	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return unknown
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if isMergeKey(node.Content[i]) {
				unknown = collectMerged(node.Content[i+1], typ, prefix, unknown)
				continue
			}
			unknown = collectUnknownKeys(node.Content[i+1], typ.Elem(), prefix+node.Content[i].Value+".", unknown)
		}
	}
	return unknown
}

// isMergeKey reports whether key is the YAML merge key (`<<`, tag !!merge),
// which yaml.v3 resolves by merging the referenced mapping(s) into the
// enclosing one instead of decoding it as a field.
func isMergeKey(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && key.ShortTag() == "!!merge"
}

// collectMerged checks the mapping(s) a merge key brings in against the type
// of the mapping they are merged into, so a typo inside a merged anchor is
// reported with the enclosing prefix. The value is a mapping, an alias to
// one, or a sequence of those.
func collectMerged(val *yaml.Node, typ reflect.Type, prefix string, unknown []string) []string {
	if val.Kind == yaml.AliasNode && val.Alias != nil {
		val = val.Alias
	}
	if val.Kind == yaml.SequenceNode {
		for _, elem := range val.Content {
			unknown = collectMerged(elem, typ, prefix, unknown)
		}
		return unknown
	}
	return collectUnknownKeys(val, typ, prefix, unknown)
}

// yamlField finds the struct field whose yaml tag (or lower-cased name, the
// yaml.v3 default) is name.
func yamlField(typ reflect.Type, name string) (reflect.StructField, bool) {
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == "-" {
			continue
		}
		if tag == "" {
			tag = strings.ToLower(f.Name)
		}
		if tag == name {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// Warnings reports the unknown keys and ineffective lint settings of
// configuration files, each file at most once, to a writer. It is safe for
// concurrent use. Create one per unit of work that should report a file once
// (the CLI uses one per command run); a long-lived process such as an editor
// integration should create a fresh one per load so that a file edited between
// loads is reported again. A nil *Warnings discards every warning.
type Warnings struct {
	mu       sync.Mutex
	out      io.Writer
	reported map[string]bool
}

// NewWarnings returns a Warnings that writes to w. A nil w discards warnings.
func NewWarnings(w io.Writer) *Warnings {
	if w == nil {
		w = io.Discard
	}
	return &Warnings{out: w, reported: map[string]bool{}}
}

// report prints the warnings about the file at path, unless this Warnings has
// already reported that file.
func (w *Warnings) report(path string, warnings []string) {
	if w == nil || len(warnings) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.reported[path] {
		return
	}
	w.reported[path] = true
	for _, warning := range warnings {
		_, _ = fmt.Fprintf(w.out, "warning: %s: %s\n", path, warning)
	}
}

// EnvConfigPath is the environment variable that names the configuration file
// to load instead of searching for one. An explicit --config or --file flag
// takes precedence over it.
const EnvConfigPath = lintconfig.EnvPath

// LoadDefault loads the file named by GOSQLX_CONFIG when it is set, else the
// first configuration file found in the search path, or
// the defaults when there is none. A file that is found but cannot be read,
// parsed or validated is an error that names the file: it is never skipped, so
// a typo in .gosqlx.yml cannot silently change what the commands do.
// Unknown keys are reported on os.Stderr, as by Load.
func LoadDefault() (*Config, error) {
	cfg, _, err := LoadDefaultWithSource()
	return cfg, err
}

// LoadDefaultWithSource is LoadDefault that also reports the path of the file
// the configuration came from. The path is empty when no file was found and
// the defaults are returned.
func LoadDefaultWithSource() (*Config, string, error) {
	return LoadDefaultWith(NewWarnings(os.Stderr))
}

// LoadDefaultWith is LoadDefaultWithSource that reports unknown keys to warn,
// as LoadWith does.
func LoadDefaultWith(warn *Warnings) (*Config, string, error) {
	if path := os.Getenv(EnvConfigPath); path != "" {
		config, err := LoadWith(path, warn)
		if err != nil {
			return nil, path, fmt.Errorf("%s=%s: %w", EnvConfigPath, path, err)
		}
		return config, path, nil
	}

	// The editor uses the same search (pkg/lsp).
	if path := lintconfig.Find(""); path != "" {
		config, err := LoadWith(path, warn)
		if err != nil {
			return nil, path, fmt.Errorf("%s: %w", path, err)
		}
		return config, path, nil
	}

	// No config file found, return defaults
	return DefaultConfig(), "", nil
}

// Save writes the configuration to the specified path
func (c *Config) Save(path string) error {
	// Expand home directory if present
	if len(path) > 0 && path[0] == '~' {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("failed to get home directory: %w", err)
		}
		path = filepath.Join(home, path[1:])
	}

	// Marshal to YAML
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	// Write to file
	// G306: Use 0600 for better security (owner read/write only)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	// Validate format settings
	if c.Format.Indent < 0 || c.Format.Indent > 8 {
		return fmt.Errorf("format.indent must be between 0 and 8, got %d", c.Format.Indent)
	}
	if c.Format.MaxLineLength < 0 || c.Format.MaxLineLength > 500 {
		return fmt.Errorf("format.max_line_length must be between 0 and 500, got %d", c.Format.MaxLineLength)
	}

	// Validate dialect (empty string means permissive/no dialect gates)
	if c.Validation.Dialect != "" {
		if _, err := keywords.ResolveDialect(c.Validation.Dialect); err != nil {
			return fmt.Errorf("validate.dialect must be one of: %v, got '%s'", keywords.DialectNames(), c.Validation.Dialect)
		}
	}

	if c.Validation.Security.MaxFileSize < 0 {
		return fmt.Errorf("validate.security.max_file_size must not be negative, got %d", c.Validation.Security.MaxFileSize)
	}

	// Validate output format
	validFormats := []string{"json", "yaml", "table", "tree", "auto"}
	formatValid := slices.Contains(validFormats, c.Output.Format)
	if !formatValid {
		return fmt.Errorf("output.format must be one of: %v, got '%s'", validFormats, c.Output.Format)
	}

	return nil
}

// Merge applies settings from another config, with the other config taking precedence
func (c *Config) Merge(other *Config) {
	// This allows CLI flags to override config file settings
	// Only non-zero values from 'other' are applied

	// Format settings
	if other.Format.Indent != 0 {
		c.Format.Indent = other.Format.Indent
	}
	if other.Format.MaxLineLength != 0 {
		c.Format.MaxLineLength = other.Format.MaxLineLength
	}
	// Booleans need special handling since false is a valid value
	// We'd need a way to detect if a flag was explicitly set
	// For now, we just copy the values
	c.Format.UppercaseKeywords = other.Format.UppercaseKeywords
	c.Format.Compact = other.Format.Compact

	// Validation settings
	if other.Validation.Dialect != "" {
		c.Validation.Dialect = other.Validation.Dialect
	}
	if other.Validation.Pattern != "" && other.Validation.Pattern != "*.sql" {
		c.Validation.Pattern = other.Validation.Pattern
	}
	c.Validation.StrictMode = other.Validation.StrictMode
	c.Validation.Params = other.Validation.Params
	c.Validation.Jinja = other.Validation.Jinja
	c.Validation.Recursive = other.Validation.Recursive

	// Output settings
	if other.Output.Format != "" && other.Output.Format != "auto" {
		c.Output.Format = other.Output.Format
	}
	c.Output.Verbose = other.Output.Verbose

	// Analyze settings
	c.Analyze.Security = other.Analyze.Security
	c.Analyze.Performance = other.Analyze.Performance
	c.Analyze.Complexity = other.Analyze.Complexity
	c.Analyze.All = other.Analyze.All

	// Lint settings
	if other.Rules != nil {
		c.Rules = other.Rules
	}
	if other.Ignore != nil {
		c.Ignore = other.Ignore
	}
	if other.DefaultSeverity != "" {
		c.DefaultSeverity = other.DefaultSeverity
	}
}
