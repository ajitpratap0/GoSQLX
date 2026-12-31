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

package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Valid output format constants
const (
	OutputFormatText  = "text"
	OutputFormatJSON  = "json"
	OutputFormatSARIF = "sarif"
)

// ValidOutputFormats lists all supported output formats for validation
var ValidOutputFormats = []string{OutputFormatText, OutputFormatJSON, OutputFormatSARIF}

// trackChangedFlags returns a map of flag names that were explicitly set on the command line.
// This includes both local flags and parent persistent flags.
func trackChangedFlags(cmd *cobra.Command) map[string]bool {
	flagsChanged := make(map[string]bool)
	// f.Changed, not Visit: Visit lists every flag ever set on the FlagSet,
	// so a reused command (tests run several in one process) would report
	// flags of an earlier run as set.
	mark := func(f *pflag.Flag) {
		if f.Changed {
			flagsChanged[f.Name] = true
		}
	}
	cmd.Flags().VisitAll(mark)
	if cmd.Parent() != nil && cmd.Parent().PersistentFlags() != nil {
		cmd.Parent().PersistentFlags().VisitAll(mark)
	}
	return flagsChanged
}

// validDialectsText returns the comma-separated list of user-selectable
// dialect names, derived from keywords.DialectNames so CLI help and errors
// never drift from what the library accepts.
func validDialectsText() string {
	return strings.Join(keywords.DialectNames(), ", ")
}

// noDialectDefault is the --dialect default note of commands that apply no
// dialect unless one is named: the flag has no default value, and passing
// none does not select PostgreSQL.
const noDialectDefault = "default: none, no dialect is applied"

// dialectFlagUsage builds the help text for a --dialect flag. suffix is the
// command-specific default note, e.g. noDialectDefault or "config: validate.dialect".
func dialectFlagUsage(suffix string) string {
	return fmt.Sprintf("SQL dialect: %s (%s); case-insensitive, aliases: %s", validDialectsText(), suffix, dialectAliasText())
}

func addJinjaFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("jinja", false, "read Jinja and dbt templates (config: validate.jinja)")
}

func jinjaEnabled(cmd *cobra.Command, cfg *config.Config) bool {
	if flagSet(cmd, "jinja") {
		enabled, _ := cmd.Flags().GetBool("jinja")
		return enabled
	}
	return cfg.Validation.Jinja
}

// addHostSyntaxFlags adds the flags that hostSyntax reads.
func addHostSyntaxFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("params", false, "read application parameters in every dialect: ?, :name, %s, %(name)s (config: validate.params)")
}

// hostSyntax returns the notations to read besides the dialect: the flags of
// addHostSyntaxFlags when given, the configuration file otherwise.
func hostSyntax(cmd *cobra.Command, cfg *config.Config) (models.HostSyntax, error) {
	params := cfg.Validation.Params
	if flagSet(cmd, "params") {
		var err error
		if params, err = cmd.Flags().GetBool("params"); err != nil {
			return 0, err
		}
	}
	var host models.HostSyntax
	if params {
		host |= models.HostParameters
	}
	return host, nil
}

// tokenizerForDialect returns a tokenizer configured for the given dialect
// together with a release function that must be called when tokenization is
// complete (use defer).
//
// For the default (empty) dialect a pooled tokenizer is used and returned to the
// pool. For an explicit dialect a fresh, non-pooled tokenizer is created: the
// tokenizer pool's Reset does not clear dialect/keyword state, so returning a
// dialect-configured tokenizer to the pool would leak that state to later
// callers. Callers should validate the dialect with validateDialectName first;
// NewWithDialect silently falls back to PostgreSQL for unknown names.
func tokenizerForDialect(dialect string) (*tokenizer.Tokenizer, func(), error) {
	if dialect == "" {
		tkz := tokenizer.GetTokenizer()
		return tkz, func() { tokenizer.PutTokenizer(tkz) }, nil
	}
	tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
	if err != nil {
		return nil, nil, err
	}
	return tkz, func() {}, nil
}

// parserForDialect builds a parser configured for the given dialect. An empty
// dialect yields the default parser.
func parserForDialect(dialect string) *parser.Parser {
	if dialect == "" {
		return parser.NewParser()
	}
	return parser.NewParser(parser.WithDialect(dialect))
}

// hasStatementTokens reports whether the input holds anything to parse
// besides the end-of-input marker and statement terminators; it is
// cmdutil.HasStatementTokens.
func hasStatementTokens(tokens []models.TokenWithSpan, comments []models.Comment) bool {
	return cmdutil.HasStatementTokens(tokens, comments)
}
