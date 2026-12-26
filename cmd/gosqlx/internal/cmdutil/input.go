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

package cmdutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"golang.org/x/term"
)

const (
	// MaxFileSize limits file size to prevent DoS attacks (10MB).
	MaxFileSize = 10 * 1024 * 1024

	// MaxStdinSize limits stdin input to prevent DoS attacks (10MB).
	MaxStdinSize = 10 * 1024 * 1024
)

// ErrEmptyFile is returned (wrapped) when an input file has no content.
var ErrEmptyFile = errors.New("file is empty")

// InputType represents the type of input detected.
type InputType int

const (
	// InputTypeSQL indicates direct SQL query string input.
	InputTypeSQL InputType = iota
	// InputTypeFile indicates file path input.
	InputTypeFile
)

// InputResult contains the detected input type and content.
type InputResult struct {
	Type    InputType
	Content []byte
	Source  string // Original input string or file path
}

// DetectAndReadInput robustly detects whether input is a file path or direct SQL
// and returns the SQL content with proper validation and security limits.
func DetectAndReadInput(input string) (*InputResult, error) {
	return DetectAndReadInputLimit(input, 0)
}

// DetectAndReadInputLimit is DetectAndReadInput with the configured maximum
// file size (see MaxFileSizeFor). It applies to files only: inline SQL keeps
// the MaxFileSize limit.
func DetectAndReadInputLimit(input string, maxFileSize int64) (*InputResult, error) {
	// Blank input is inline SQL with no statements, like an empty file or
	// stdin; os.Stat("") fails, so it is never read as a path.
	input = strings.TrimSpace(input)

	_, statErr := os.Stat(input)
	if statErr == nil {
		if err := validate.ValidateInputFileLimit(input, maxFileSize); err != nil {
			return nil, fmt.Errorf("security validation failed: %w", err)
		}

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

	if LooksLikePath(input) {
		return nil, fmt.Errorf("file not found: %s: %w", input, statErr)
	}

	if len(input) > MaxFileSize {
		return nil, fmt.Errorf("SQL query too long: %d characters (max %d)", len(input), MaxFileSize)
	}

	return &InputResult{
		Type:    InputTypeSQL,
		Content: []byte(input),
		Source:  "direct input",
	}, nil
}

// MaxFileSizeFor returns validate.security.max_file_size for input when it
// names an existing file, for commands that use no other setting of
// .gosqlx.yml. Inline SQL needs no file limit, so the configuration is not
// loaded for it and 0 is returned.
func MaxFileSizeFor(input string, warn *config.Warnings) (int64, error) {
	if _, err := os.Stat(strings.TrimSpace(input)); err != nil {
		return 0, nil
	}
	cfg, _, err := config.LoadDefaultWith(warn)
	if err != nil {
		return 0, err
	}
	return cfg.Validation.Security.MaxFileSize, nil
}

// IsValidSQLFileExtension checks if the file extension is acceptable for SQL.
func IsValidSQLFileExtension(ext string) bool {
	switch ext {
	case ".sql", ".txt":
		return true
	default:
		return false
	}
}

// LooksLikePath reports whether input is a file path (or glob) rather than
// inline SQL: a single token with no whitespace that contains a path
// separator or a glob character, or ends in .sql or .txt. Input that starts
// with a comment or "(" is always SQL. Everything else is inline SQL; the
// parser reports a positioned error for text that is not SQL.
func LooksLikePath(input string) bool {
	s := strings.TrimSpace(input)
	if s == "" || strings.ContainsAny(s, " \t\r\n\f\v") {
		return false
	}
	if s[0] == '(' || strings.HasPrefix(s, "--") || strings.HasPrefix(s, "/*") {
		return false
	}
	lower := strings.ToLower(s)
	return strings.ContainsAny(s, "/\\*?[") || strings.ContainsRune(s, filepath.Separator) ||
		strings.HasSuffix(lower, ".sql") || strings.HasSuffix(lower, ".txt")
}

// LooksLikeSQL reports whether input is inline SQL rather than a file path.
// It is the inverse of LooksLikePath: blank input is inline SQL with no
// statements, so `gosqlx validate ""` gets the verdict of an empty file.
func LooksLikeSQL(input string) bool {
	return !LooksLikePath(input)
}

// ExpandFileArgs expands file arguments, handling directories and wildcards.
func ExpandFileArgs(args []string) ([]string, error) {
	var expanded []string

	for _, arg := range args {
		stat, err := os.Stat(arg)
		if err != nil {
			expanded = append(expanded, arg)
			continue
		}

		if stat.IsDir() {
			files, err := ExpandDirectory(arg)
			if err != nil {
				return nil, fmt.Errorf("failed to expand directory %s: %w", arg, err)
			}
			expanded = append(expanded, files...)
		} else {
			expanded = append(expanded, arg)
		}
	}

	return expanded, nil
}

// ExpandDirectory finds SQL files in a directory.
func ExpandDirectory(dir string) ([]string, error) {
	var files []string

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))

		if IsValidSQLFileExtension(ext) {
			fullPath := filepath.Join(dir, name)
			files = append(files, fullPath)
		}
	}

	return files, nil
}

// ValidateFileAccess checks if we can read the file and it meets size requirements.
func ValidateFileAccess(path string) error {
	return validate.ValidateInputFile(path)
}

// IsStdinPipe detects if stdin is a pipe (not a terminal).
func IsStdinPipe() bool {
	return !term.IsTerminal(int(os.Stdin.Fd())) // #nosec G115
}

// ReadFromStdin reads SQL content from stdin with security limits.
func ReadFromStdin() ([]byte, error) {
	limitedReader := io.LimitedReader{
		R: os.Stdin,
		N: MaxStdinSize + 1,
	}

	content, err := io.ReadAll(&limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read from stdin: %w", err)
	}

	if len(content) > MaxStdinSize {
		return nil, fmt.Errorf("stdin input too large: exceeds %d bytes limit", MaxStdinSize)
	}

	return content, nil
}

// GetInputSource determines the source of input and returns the content.
func GetInputSource(arg string) (*InputResult, error) {
	if arg == "-" {
		content, err := ReadFromStdin()
		if err != nil {
			return nil, err
		}
		return &InputResult{
			Type:    InputTypeSQL,
			Content: content,
			Source:  "stdin",
		}, nil
	}

	return DetectAndReadInput(arg)
}

// WriteOutput writes content to the specified output destination.
func WriteOutput(content []byte, outputFile string, writer io.Writer) error {
	if outputFile != "" {
		if err := os.WriteFile(outputFile, content, 0600); err != nil { // #nosec G306,G703
			return fmt.Errorf("failed to write to file %s: %w", outputFile, err)
		}
		return nil
	}

	_, err := writer.Write(content)
	if err != nil {
		if IsBrokenPipe(err) {
			return nil
		}
		return fmt.Errorf("failed to write output: %w", err)
	}

	return nil
}

// IsBrokenPipe checks if an error is a broken pipe error.
func IsBrokenPipe(err error) bool {
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno == syscall.EPIPE
	}
	return false
}

// ValidateStdinInput validates stdin content for security.
func ValidateStdinInput(content []byte) error {
	// Empty input is valid: it holds no statements, like an empty file.
	if len(content) > MaxStdinSize {
		return fmt.Errorf("input too large: %d bytes (max %d)", len(content), MaxStdinSize)
	}

	for i := 0; i < len(content) && i < 512; i++ {
		if content[i] == 0 {
			return fmt.Errorf("binary data detected in input")
		}
	}

	return nil
}

// DetectInputMode determines the input mode based on arguments and stdin state.
func DetectInputMode(args []string) (bool, string, error) {
	if len(args) > 0 && args[0] == "-" {
		return true, "-", nil
	}

	if len(args) == 0 {
		if IsStdinPipe() {
			return true, "-", nil
		}
		return false, "", fmt.Errorf("no input provided")
	}

	return false, args[0], nil
}

// ReadInputWithFallback tries to read from the specified source with stdin fallback.
func ReadInputWithFallback(args []string) (*InputResult, error) {
	useStdin, inputArg, err := DetectInputMode(args)
	if err != nil {
		return nil, err
	}

	if useStdin {
		content, err := ReadFromStdin()
		if err != nil {
			return nil, err
		}

		if err := ValidateStdinInput(content); err != nil {
			return nil, fmt.Errorf("stdin validation failed: %w", err)
		}

		return &InputResult{
			Type:    InputTypeSQL,
			Content: content,
			Source:  "stdin",
		}, nil
	}

	return GetInputSource(inputArg)
}

// ShouldReadFromStdin determines if we should read from stdin based on args.
func ShouldReadFromStdin(args []string) bool {
	if len(args) > 0 && args[0] == "-" {
		return IsStdinPipe()
	}

	if len(args) == 0 && IsStdinPipe() {
		return true
	}

	return false
}
