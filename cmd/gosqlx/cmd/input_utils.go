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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
)

const (
	// MaxFileSize limits file size to prevent DoS attacks.
	//
	// Default: 10MB (10 * 1024 * 1024 bytes)
	//
	// This is the maximum size for files and stdin input to prevent:
	//   - Memory exhaustion
	//   - Denial of service attacks
	//   - Processing timeouts
	MaxFileSize = 10 * 1024 * 1024
)

// ErrEmptyFile is returned (wrapped) when an input file has no content.
var ErrEmptyFile = errors.New("file is empty")

// ErrFileNotFound is returned (wrapped) when an argument looks like a file
// path (see looksLikePath) but names no file.
var ErrFileNotFound = errors.New("file not found")

// InputType represents the type of input detected.
//
// Used to distinguish between direct SQL input and file-based input
// for appropriate handling in commands.
type InputType int

const (
	// InputTypeSQL indicates direct SQL query string input.
	InputTypeSQL InputType = iota
	// InputTypeFile indicates file path input.
	InputTypeFile
)

// InputResult contains the detected input type and content.
//
// Returned by DetectAndReadInput to provide both the raw SQL content
// and metadata about the input source.
//
// Fields:
//   - Type: Input type (InputTypeSQL or InputTypeFile)
//   - Content: Raw SQL content as bytes
//   - Source: Original input string or file path for error reporting
type InputResult struct {
	Type    InputType
	Content []byte
	Source  string // Original input string or file path
}

// DetectAndReadInput robustly detects whether input is a file path or direct SQL.
//
// This function implements intelligent input detection with security validation.
// It determines if the input is a file path or direct SQL and returns the
// appropriate content with full security checks.
//
// Detection logic:
//  1. Check if input is a valid file path (os.Stat succeeds)
//  2. If file exists, validate security and read content
//  3. If not a file, treat a path-like token (separator, glob or .sql/.txt, no whitespace) as a missing file, anything else as SQL
//  4. The parser reports invalid SQL with a position
//
// Security measures:
//   - File path validation (path traversal prevention)
//   - File size limits (10MB default)
//   - SQL length limits for direct input
//   - Binary data detection
//   - File extension validation
//
// Parameters:
//   - input: String that may be a file path or direct SQL
//
// Returns:
//   - *InputResult: Detected input with content and metadata
//   - error: If validation fails or input is invalid
//
// Example:
//
//	// File input
//	result, err := DetectAndReadInput("query.sql")
//	// result.Type == InputTypeFile, result.Content contains file contents
//
//	// Direct SQL
//	result, err := DetectAndReadInput("SELECT * FROM users")
//	// result.Type == InputTypeSQL, result.Content contains SQL query
//
//	// Blank input is SQL with no statements
//	result, err := DetectAndReadInput("")
//	// result.Type == InputTypeSQL, len(result.Content) == 0
//
//	// Error case
//	result, err := DetectAndReadInput("nonexistent.sql")
//	// Returns file not found error
//
// DetectAndReadInput robustly detects whether input is a file path or direct SQL
// and returns the SQL content with proper validation and security limits
func DetectAndReadInput(input string) (*InputResult, error) {
	return DetectAndReadInputLimit(input, 0)
}

// DetectAndReadInputLimit is DetectAndReadInput with the configured maximum
// file size (validate.security.max_file_size; 0 means the 10MB default, and
// a larger value does not raise it). It applies to files only: inline SQL keeps the MaxFileSize limit.
func DetectAndReadInputLimit(input string, maxFileSize int64) (*InputResult, error) {
	// Blank input is inline SQL with no statements, like an empty file or
	// stdin; os.Stat("") fails, so it is never read as a path.
	// Detect paths on the trimmed text, but keep SQL as written so error
	// positions are those of the input (as for stdin and files).
	sql := input
	input = strings.TrimSpace(input)

	// Check if input looks like a file path using os.Stat
	_, statErr := os.Stat(input)
	if statErr == nil {
		// Input is a valid file path - perform comprehensive security validation
		if err := validate.ValidateInputFileLimit(input, maxFileSize); err != nil {
			return nil, fmt.Errorf("security validation failed: %w", err)
		}

		// Read the file
		content, err := validate.ReadFileLimit(input, maxFileSize)
		if err != nil {
			return nil, fmt.Errorf("failed to read file %s: %w", input, err)
		}

		if len(content) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrEmptyFile, input)
		}

		return &InputResult{
			Type:    InputTypeFile,
			Content: content,
			Source:  input,
		}, nil
	}

	// SQL can contain path separators in comments, division, or string literals.
	// Only report a missing path when the input does not look like SQL.
	if looksLikePath(input) {
		return nil, fmt.Errorf("%w: %s: %w", ErrFileNotFound, input, statErr)
	}

	// Not a path: treat as direct SQL; the parser reports positioned errors.
	// Security check: SQL length limit
	if len(sql) > MaxFileSize {
		return nil, fmt.Errorf("SQL query too long: %d characters (max %d)", len(sql), MaxFileSize)
	}

	return &InputResult{
		Type:    InputTypeSQL,
		Content: []byte(sql),
		Source:  "direct input",
	}, nil
}

// isValidSQLFileExtension checks if the file extension is acceptable for SQL
func isValidSQLFileExtension(ext string) bool {
	switch ext {
	case ".sql", ".txt", "": // Allow .sql, .txt, and files without extension
		return true
	default:
		return false
	}
}

// looksLikeSQL reports whether input is inline SQL rather than a file path;
// it is cmdutil.LooksLikeSQL, the one implementation shared by every command.
func looksLikeSQL(input string) bool {
	return cmdutil.LooksLikeSQL(input)
}

// ExpandFileArgs expands file arguments, handling directories and wildcards
// This centralizes the file expansion logic used across multiple commands
func ExpandFileArgs(args []string) ([]string, error) {
	var expanded []string

	for _, arg := range args {
		// Check if argument is a file or directory
		stat, err := os.Stat(arg)
		if err != nil {
			// If stat fails, treat as direct SQL or invalid path
			expanded = append(expanded, arg)
			continue
		}

		if stat.IsDir() {
			// Expand directory to find SQL files
			files, err := expandDirectory(arg)
			if err != nil {
				return nil, fmt.Errorf("failed to expand directory %s: %w", arg, err)
			}
			expanded = append(expanded, files...)
		} else {
			// Single file
			expanded = append(expanded, arg)
		}
	}

	return expanded, nil
}

// expandDirectory finds SQL files in a directory
func expandDirectory(dir string) ([]string, error) {
	var files []string

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue // Skip subdirectories
		}

		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))

		// Only include SQL-like files
		if isValidSQLFileExtension(ext) {
			fullPath := filepath.Join(dir, name)
			files = append(files, fullPath)
		}
	}

	return files, nil
}

// ValidateFileAccess checks if we can read the file and it meets size requirements
// Now uses enhanced security validation with path traversal and symlink checks
func ValidateFileAccess(path string) error {
	// Use the enhanced security validator from internal package
	return validate.ValidateInputFile(path)
}

// looksLikePath reports whether input is a file path or glob rather than
// inline SQL; it is cmdutil.LooksLikePath.
func looksLikePath(input string) bool {
	return cmdutil.LooksLikePath(input)
}
