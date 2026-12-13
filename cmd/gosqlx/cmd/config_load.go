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
	"context"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
)

// configWarningsKey is the context key of the command run's config.Warnings.
type configWarningsKey struct{}

// startConfigWarnings gives this command run its own config.Warnings, writing
// to the command's stderr, so that each unknown .gosqlx.yml key is reported
// once per file per run however many times the run loads the configuration
// (inline SQL with validate -f json or --output-format sarif loads it twice). Nothing is
// shared between runs.
func startConfigWarnings(cmd *cobra.Command) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, configWarningsKey{}, config.NewWarnings(cmd.ErrOrStderr())))
}

// configWarnings returns the command run's config.Warnings, or a fresh one on
// the command's stderr when the run has none (a RunE called directly).
func configWarnings(cmd *cobra.Command) *config.Warnings {
	if ctx := cmd.Context(); ctx != nil {
		if w, ok := ctx.Value(configWarningsKey{}).(*config.Warnings); ok && w != nil {
			return w
		}
	}
	return config.NewWarnings(cmd.ErrOrStderr())
}

// loadConfig loads the default .gosqlx.yml for cmd, reporting unknown keys
// through the run's config.Warnings.
func loadConfig(cmd *cobra.Command) (*config.Config, error) {
	cfg, _, err := config.LoadDefaultWith(configWarnings(cmd))
	return cfg, err
}
