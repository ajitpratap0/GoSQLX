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

// Package config provides .gosqlx.yml configuration loading for the linter.
//
// The configuration file controls which rules run, their severity overrides,
// optional per-rule parameters, and file ignore patterns. It is typically
// committed to a project root so a team shares a consistent lint policy.
//
// Example .gosqlx.yml:
//
//	rules:
//	  L001:
//	    enabled: true
//	    severity: error
//	  L005:
//	    enabled: true
//	    params:
//	      max_length: 120
//	  L011:
//	    enabled: false
//	ignore:
//	  - "migrations/*.sql"
//	  - "vendor/**"
//	default_severity: warning
//
// Typical use:
//
//	cfg, err := config.LoadDefault()
//	if err != nil && !errors.Is(err, config.ErrNotFound) {
//	    log.Fatal(err)
//	}
//	rules := cfg.Apply(allRules)
//	l := linter.NewWithIgnore(cfg, rules...)
//
// The file is the one the gosqlx command reads, so it may also hold the
// command's own sections (format, validate, output, analyze), which this package
// skips.
//
// Unknown rule IDs, parameters and keys are reported via Config.Warnings but do
// not cause Load to fail. This allows forward compatibility when older
// installations read configs that reference newer rules. A parameter whose value
// the rule cannot use is an error.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"gopkg.in/yaml.v3"
)

// DefaultFilename is the conventional name for the linter configuration file.
const DefaultFilename = ".gosqlx.yml"

// EnvPath is the environment variable that names the configuration file to use
// instead of searching for one. Find and the gosqlx command honor it.
const EnvPath = "GOSQLX_CONFIG"

// ErrNotFound is returned by LoadDefault when no .gosqlx.yml is found while
// walking up from the current working directory. Callers that want to treat a
// missing config as "use built-in defaults" should check with errors.Is.
var ErrNotFound = errors.New("gosqlx: no .gosqlx.yml found")

// RuleConfig represents per-rule configuration entries.
//
// A rule entry may set Enabled, override Severity (error | warning | info), and
// supply rule-specific Params. Rules that take params implement
// linter.Configurable: L003 max_consecutive, L004 max_depth and indent_size,
// L005 max_length, L007 case (upper | lower), L008 style (trailing | leading) and L009 as
// (any | explicit).
type RuleConfig struct {
	// Enabled is an optional pointer so the zero value ("not set") differs
	// from an explicit `enabled: false`. An explicit true also adds the rule to
	// a profile that does not have it (see BuiltinRules).
	Enabled *bool `yaml:"enabled,omitempty"`

	// Severity overrides the rule's default severity. Empty means "no override".
	Severity string `yaml:"severity,omitempty"`

	// Params are rule-specific parameters (e.g. max_length for L005).
	// The types are whatever YAML produces (int, string, bool, []interface{}, map).
	Params map[string]any `yaml:"params,omitempty"`
}

// Config represents the parsed contents of a .gosqlx.yml file.
//
// Config is immutable after Load returns. Methods on *Config do not mutate it.
type Config struct {
	// Rules maps rule IDs (e.g. "L001") to per-rule configuration.
	Rules map[string]RuleConfig `yaml:"rules"`

	// Ignore is a list of glob patterns for file paths to skip during linting.
	// Patterns support "*" (single path segment) and "**" (any number of
	// segments). Patterns are matched against the filename passed to the
	// linter (LintFile or LintDirectory entries) and, when Path is set, against
	// its path relative to the directory of the configuration file.
	Ignore []string `yaml:"ignore"`

	// DefaultSeverity, if set, is applied to rules whose RuleConfig.Severity
	// is empty. Valid values: "error", "warning", "info". Empty means the
	// rule's built-in severity is used.
	DefaultSeverity string `yaml:"default_severity"`

	// Path is the absolute filesystem path the config was loaded from.
	// Empty for configs constructed in memory.
	Path string `yaml:"-"`

	// Warnings are non-fatal diagnostics produced during Load (e.g. unknown
	// rule IDs, unknown severity values). They are forward-compatibility
	// signals, not errors.
	Warnings []string `yaml:"-"`
}

// Load reads and parses the configuration file at the given path.
//
// Returns an error if the file cannot be read, contains invalid YAML or gives a
// rule a parameter value it cannot use. Unknown keys, rule IDs, parameters and
// severity values become Warnings rather than errors so the linter can keep
// running against newer configs.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("gosqlx config: resolve path %q: %w", path, err)
	}

	data, err := os.ReadFile(filepath.Clean(abs)) // #nosec G304 -- config path is user-provided by design
	if err != nil {
		return nil, fmt.Errorf("gosqlx config: read %s: %w", abs, err)
	}

	return parse(data, abs)
}

// LoadDefault searches for .gosqlx.yml starting at the current working
// directory and walking up toward the filesystem root. It returns the first
// match found, or ErrNotFound if none exists.
//
// Use errors.Is(err, ErrNotFound) to distinguish "no config" from a real
// I/O or parse error.
func LoadDefault() (*Config, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("gosqlx config: getwd: %w", err)
	}
	return loadDefaultFrom(cwd)
}

// loadDefaultFrom is the testable version of LoadDefault that walks up from
// the given start directory instead of the process cwd.
func loadDefaultFrom(start string) (*Config, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return nil, fmt.Errorf("gosqlx config: abs %q: %w", start, err)
	}

	for {
		candidate := filepath.Join(dir, DefaultFilename)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return Load(candidate)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil, ErrNotFound
}

// Find returns the path of the configuration file that applies to a project in
// dir, or "" when there is none: the file named by GOSQLX_CONFIG, then
// dir/.gosqlx.yml, ~/.gosqlx.yml and /etc/gosqlx.yml. The gosqlx command uses
// this order with its working directory as dir.
func Find(dir string) string {
	if path := os.Getenv(EnvPath); path != "" {
		return path
	}
	paths := []string{filepath.Join(dir, DefaultFilename)}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, DefaultFilename))
	}
	for _, path := range append(paths, "/etc/gosqlx.yml") {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// file is what a .gosqlx.yml may hold: the lint settings and the sections that
// only the gosqlx command reads.
type file struct {
	Config   `yaml:",inline"`
	Format   any `yaml:"format"`
	Validate any `yaml:"validate"`
	Output   any `yaml:"output"`
	Analyze  any `yaml:"analyze"`
}

// parse parses YAML bytes into a *Config. It attaches Path for diagnostics and
// populates Warnings for everything unknown. Invalid YAML and unusable
// parameter values are errors.
func parse(data []byte, path string) (*Config, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	err := dec.Decode(&f)
	var unknown []string
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		// Decoding again without the check tells unknown keys, which the
		// gosqlx command only warns about too, from values of the wrong type.
		unknown = typeErr.Errors
		f = file{}
		err = yaml.Unmarshal(data, &f)
	}
	if err != nil && !errors.Is(err, io.EOF) { // EOF: empty or only comments
		return nil, fmt.Errorf("gosqlx config: parse %s: %w", path, err)
	}

	cfg := &f.Config
	cfg.Path = path
	for _, u := range unknown {
		// "line 3: field foo not found in type config.file"
		u, _, _ = strings.Cut(u, " not found in type ")
		cfg.Warnings = append(cfg.Warnings, "unknown key ignored: "+u)
	}
	warnings, err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("gosqlx config: %s: %w", path, err)
	}
	cfg.Warnings = append(cfg.Warnings, warnings...)
	if !isValidSeverity(cfg.DefaultSeverity) {
		cfg.DefaultSeverity = ""
	}
	return cfg, nil
}

// Validate checks the settings against the built-in rules. It returns a warning
// for each setting that has no effect (unknown rule, parameter or severity,
// malformed ignore pattern) and an error when a rule cannot use the value of one
// of its parameters. Load calls it; call it for a Config built in Go.
func (c *Config) Validate() (warnings []string, err error) {
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

	if c.DefaultSeverity != "" && !isValidSeverity(c.DefaultSeverity) {
		warn("unknown default_severity %q (valid: error, warning, info)", c.DefaultSeverity)
	}

	builtin := make(map[string]linter.Rule)
	for _, r := range rules.FullRules(rules.DefaultCoreConfig()) {
		builtin[r.ID()] = r
	}
	for _, id := range slices.Sorted(maps.Keys(c.Rules)) {
		rc := c.Rules[id]
		if !linter.IsValidRuleID(id) {
			warn("unknown rule ID %q (forward-compat: ignored)", id)
			continue
		}
		if rc.Severity != "" && !isValidSeverity(rc.Severity) {
			warn("rule %s: unknown severity %q (valid: error, warning, info)", id, rc.Severity)
		}
		var names []string
		if r, ok := builtin[id].(linter.Configurable); ok {
			names = r.ParamNames()
			if _, err := r.WithParams(rc.Params); err != nil {
				return warnings, fmt.Errorf("rules.%s.params: %w", id, err)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(rc.Params)) {
			if !slices.Contains(names, name) {
				warn("rule %s: unknown parameter %q (valid: %s)", id, name, cmp.Or(strings.Join(names, ", "), "none"))
			}
		}
	}

	// Test the patterns against a probe so malformed ones surface now.
	for _, pat := range c.Ignore {
		if _, err := matchGlob(pat, "probe.sql"); err != nil {
			warn("invalid ignore pattern %q: %v", pat, err)
		}
	}
	return warnings, nil
}

// isValidSeverity reports whether s is one of the three accepted severity
// strings. Empty strings are NOT considered valid by this function (callers
// that treat empty as "no override" should check that separately).
func isValidSeverity(s string) bool {
	switch linter.Severity(s) {
	case linter.SeverityError, linter.SeverityWarning, linter.SeverityInfo:
		return true
	}
	return false
}

// Apply filters and configures the given rules per this config.
//
// Behavior:
//   - A rule entry with Enabled == &false drops the rule from the result.
//   - A rule entry with a valid Severity wraps the rule so Severity()
//     returns the override, and emitted Violations carry that severity.
//   - A rule with no entry uses DefaultSeverity if set and valid; otherwise
//     the rule's built-in severity.
//   - Params are applied to rules that implement linter.Configurable. A rule
//     that cannot use its params keeps its own values; Validate and Load report
//     that as an error.
//   - Rules in the config that don't appear in the input slice are ignored
//     (no rule is instantiated from nothing).
//
// The returned slice has the same order as the input, minus disabled rules.
// The input slice is not mutated.
func (c *Config) Apply(rules []linter.Rule) []linter.Rule {
	if c == nil {
		return rules
	}

	out := make([]linter.Rule, 0, len(rules))
	for _, r := range rules {
		rc, hasEntry := c.Rules[r.ID()]

		// Explicit disable.
		if hasEntry && rc.Enabled != nil && !*rc.Enabled {
			continue
		}

		out = append(out, c.configure(r))
	}
	return out
}

// configure applies the params and the severity override of r's entry.
func (c *Config) configure(r linter.Rule) linter.Rule {
	if c == nil {
		return r
	}
	rc := c.Rules[r.ID()]
	if cr, ok := r.(linter.Configurable); ok && len(rc.Params) > 0 {
		if with, err := cr.WithParams(rc.Params); err == nil {
			r = with
		}
	}
	sev := rc.Severity
	if sev == "" {
		sev = c.DefaultSeverity
	}
	if isValidSeverity(sev) && linter.Severity(sev) != r.Severity() {
		r = &configuredRule{Rule: r, sev: linter.Severity(sev)}
	}
	return r
}

// BuiltinRules returns the built-in rules a tool runs, with these settings
// applied. The profile is L001-L010, or all rules when full is set. An entry
// with `enabled: false` removes its rule and one with `enabled: true` adds it
// even when the profile does not have it. Params take precedence over core.
// A nil Config returns the profile.
func (c *Config) BuiltinRules(full bool, core rules.CoreConfig) []linter.Rule {
	inCore := len(rules.CoreRules(core))
	var out []linter.Rule
	for i, r := range rules.FullRules(core) {
		on := full || i < inCore
		if c != nil {
			if e := c.Rules[r.ID()].Enabled; e != nil {
				on = *e
			}
		}
		if on {
			out = append(out, c.configure(r))
		}
	}
	return out
}

// Select returns the built-in rules with the given IDs, in that order, with
// their params and severity applied. The caller asked for them by name, so
// `enabled: false` does not remove them. Unknown IDs are skipped.
func (c *Config) Select(ids []string, core rules.CoreConfig) []linter.Rule {
	all := rules.FullRules(core)
	var out []linter.Rule
	for _, id := range ids {
		if i := slices.IndexFunc(all, func(r linter.Rule) bool { return r.ID() == id }); i >= 0 {
			out = append(out, c.configure(all[i]))
		}
	}
	return out
}

// ShouldIgnore reports whether filename matches any Ignore pattern.
//
// Matching is performed against the raw filename, its cleaned form and, when
// Path is set, the path relative to the configuration file's directory.
// Patterns use "**" for "any number of path segments" and "*" for a single
// path segment. A nil or empty config returns false.
func (c *Config) ShouldIgnore(filename string) bool {
	if c == nil || len(c.Ignore) == 0 || filename == "" {
		return false
	}
	// Normalize path separators so Windows-style inputs still match POSIX
	// patterns. filepath.ToSlash is a no-op on non-Windows, so we replace
	// backslashes explicitly for cross-platform robustness.
	target := strings.ReplaceAll(filepath.ToSlash(filename), `\`, "/")
	cleanTarget := strings.ReplaceAll(filepath.ToSlash(filepath.Clean(filename)), `\`, "/")

	candidates := []string{target, cleanTarget}
	if c.Path != "" {
		dir, dirErr := filepath.Abs(filepath.Dir(c.Path))
		abs, absErr := filepath.Abs(filename)
		if rel, err := filepath.Rel(dir, abs); dirErr == nil && absErr == nil && err == nil && filepath.IsLocal(rel) {
			candidates = append(candidates, filepath.ToSlash(rel))
		}
	}

	for _, pat := range c.Ignore {
		for _, candidate := range candidates {
			match, err := matchGlob(pat, candidate)
			if err == nil && match {
				return true
			}
		}
	}
	return false
}

// configuredRule wraps a Rule to override its reported severity. All
// Violations returned by Check are rewritten to carry the override so reports
// are consistent with what Severity() reports.
type configuredRule struct {
	linter.Rule
	sev linter.Severity
}

// Unwrap returns the wrapped rule, so the linter finds the optional interfaces
// it implements.
func (c *configuredRule) Unwrap() linter.Rule { return c.Rule }

// WithDialect implements linter.DialectAware by binding the wrapped rule.
func (c *configuredRule) WithDialect(dialect keywords.SQLDialect) linter.Rule {
	if da, ok := c.Rule.(linter.DialectAware); ok {
		return &configuredRule{Rule: da.WithDialect(dialect), sev: c.sev}
	}
	return c
}

// WithHostSyntax implements linter.HostSyntaxAware by binding the wrapped rule.
func (c *configuredRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	if ha, ok := c.Rule.(linter.HostSyntaxAware); ok {
		return &configuredRule{Rule: ha.WithHostSyntax(host), sev: c.sev}
	}
	return c
}

// Severity returns the override severity.
func (c *configuredRule) Severity() linter.Severity { return c.sev }

// Check runs the wrapped rule and rewrites each violation's Severity field
// to the override, keeping all other fields intact.
func (c *configuredRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	vs, err := c.Rule.Check(ctx)
	if err != nil {
		return vs, err
	}
	for i := range vs {
		vs[i].Severity = c.sev
	}
	return vs, nil
}

// matchGlob implements a minimal glob matcher supporting "**" (any number of
// path segments, including zero) and "*" (a single path segment with no "/").
// It differs from filepath.Match which treats "**" the same as "*".
//
// Returns (matched, error). Errors indicate malformed patterns.
func matchGlob(pattern, name string) (bool, error) {
	pattern = filepath.ToSlash(pattern)
	name = filepath.ToSlash(name)

	// Exact match short-circuit.
	if pattern == name {
		return true, nil
	}

	// Split pattern on "/" but preserve "**" segments.
	patSegs := strings.Split(pattern, "/")
	nameSegs := strings.Split(name, "/")
	return matchSegments(patSegs, nameSegs)
}

// matchSegments matches path segments with "**" wildcard semantics.
func matchSegments(pat, name []string) (bool, error) {
	for len(pat) > 0 {
		p := pat[0]
		if p == "**" {
			// Skip consecutive "**" segments.
			for len(pat) > 0 && pat[0] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true, nil // trailing ** matches everything remaining
			}
			// Try to match the remaining pattern at every suffix of name.
			for i := 0; i <= len(name); i++ {
				ok, err := matchSegments(pat, name[i:])
				if err != nil {
					return false, err
				}
				if ok {
					return true, nil
				}
			}
			return false, nil
		}

		if len(name) == 0 {
			return false, nil
		}

		// Non-** segment must match a single name segment via filepath.Match.
		ok, err := filepath.Match(p, name[0])
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		pat = pat[1:]
		name = name[1:]
	}
	return len(name) == 0, nil
}
