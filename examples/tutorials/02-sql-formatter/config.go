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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// FormatterConfig holds all formatting preferences
type FormatterConfig struct {
	// Keyword casing: "upper" or "lower"
	KeywordCase string `json:"keyword_case"`

	// Indentation: number of spaces (use 0 for tabs)
	IndentSpaces int `json:"indent_spaces"`

	// Comma style: "leading" or "trailing"
	CommaStyle string `json:"comma_style"`
}

// DefaultConfig returns the default formatting configuration
func DefaultConfig() FormatterConfig {
	return FormatterConfig{
		KeywordCase:  "upper",
		IndentSpaces: 4,
		CommaStyle:   "leading",
	}
}

// Validate reports settings the formatter does not know
func (c FormatterConfig) Validate() error {
	if c.KeywordCase != "upper" && c.KeywordCase != "lower" {
		return fmt.Errorf("keyword_case must be upper or lower, got %q", c.KeywordCase)
	}
	if c.CommaStyle != "leading" && c.CommaStyle != "trailing" {
		return fmt.Errorf("comma_style must be leading or trailing, got %q", c.CommaStyle)
	}
	if c.IndentSpaces < 0 {
		return fmt.Errorf("indent_spaces must not be negative, got %d", c.IndentSpaces)
	}
	return nil
}

// LoadConfig loads configuration from a JSON file. Settings missing from the
// file keep their defaults, and a missing file means all defaults.
func LoadConfig(filePath string) (FormatterConfig, error) {
	config := DefaultConfig()

	data, err := os.ReadFile(filepath.Clean(filePath)) // #nosec G304,G703
	if errors.Is(err, fs.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return FormatterConfig{}, err
	}

	if err := json.Unmarshal(data, &config); err != nil {
		return FormatterConfig{}, err
	}
	return config, config.Validate()
}

// SaveConfig saves configuration to a JSON file
func SaveConfig(config FormatterConfig, filePath string) error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filePath, append(data, '\n'), 0600)
}
