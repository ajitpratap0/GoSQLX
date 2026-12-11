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

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"golang.org/x/term"
)

const (
	// MaxFileSize limits file size to prevent DoS attacks (10MB).
	MaxFileSize = 10 * 1024 * 1024

	// MaxStdinSize limits stdin input to prevent DoS attacks (10MB).
	MaxStdinSize = 10 * 1024 * 1024
)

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
	if input == "" {
		return nil, fmt.Errorf("empty input provided")
	}

	input = strings.TrimSpace(input)

	_, statErr := os.Stat(input)
	if statErr == nil {
		if err := validate.ValidateInputFile(input); err != nil {
			return nil, fmt.Errorf("security validation failed: %w", err)
		}

		content, err := os.ReadFile(input) // #nosec G304
		if err != nil {
			return nil, fmt.Errorf("failed to read file %s: %w", input, err)
		}

		if len(content) == 0 {
			return nil, fmt.Errorf("file is empty: %s", input)
		}

		return &InputResult{
			Type:    InputTypeFile,
			Content: content,
			Source:  input,
		}, nil
	}

	if !LooksLikeSQL(input) && (strings.Contains(input, string(filepath.Separator)) || strings.HasSuffix(strings.ToLower(input), ".sql")) {
		return nil, fmt.Errorf("invalid file path: %w", statErr)
	}

	if !LooksLikeSQL(input) {
		return nil, fmt.Errorf("input does not appear to be valid SQL or a file path: %s", input)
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

// IsValidSQLFileExtension checks if the file extension is acceptable for SQL.
func IsValidSQLFileExtension(ext string) bool {
	switch ext {
	case ".sql", ".txt":
		return true
	default:
		return false
	}
}

// bareStatementWords are the statement words that form a complete statement
// with no arguments. A lone word is only taken for inline SQL when it is one
// of them (or one of the long-standing SELECT, DESC, ... keywords), so a
// missing file called "backup" still reports a missing file.
var bareStatementWords = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "CREATE": true,
	"DROP": true, "ALTER": true, "TRUNCATE": true, "WITH": true, "MERGE": true,
	"EXPLAIN": true, "ANALYZE": true, "SHOW": true, "DESCRIBE": true, "DESC": true,
	"COMMIT": true, "ROLLBACK": true, "BEGIN": true, "END": true, "ABORT": true,
	"VACUUM": true, "CHECKPOINT": true,
}

// LooksLikeSQL reports whether input is inline SQL rather than a file path.
// Leading whitespace, comments and "(" are skipped; input is SQL when the
// first word is one that can start a statement (parser.IsStatementStartWord:
// the parser's own statement table, so COMMIT, GRANT, CALL, DO, COPY, SET,
// VALUES, SYSTEM, ... count too) and is not glued to a path character, as in
// "set/x.sql". A lone word counts only if it is a complete statement on its
// own. A word one edit away from a statement word followed by more text
// ("SELEC * FROM t") is also SQL, so the typo reaches the parser and gets a
// positioned error instead of "does not appear to be valid SQL".
func LooksLikeSQL(input string) bool {
	rest := skipSQLNoise(input)
	n := 0
	for n < len(rest) && isSQLWordByte(rest[n]) {
		n++
	}
	if n == 0 {
		return false
	}
	word := strings.ToUpper(rest[:n])
	if n < len(rest) && strings.IndexByte("/\\.~", rest[n]) >= 0 {
		return false
	}
	tail := strings.TrimSpace(rest[n:])
	if parser.IsStatementStartWord(word) {
		return tail != "" || bareStatementWords[word]
	}
	if tail == "" || n == len(rest) || len(word) < 4 || !isLetters(word) {
		return false
	}
	for _, w := range parser.StatementStartWords() {
		if len(w) >= 4 && oneEditApart(word, w) {
			return true
		}
	}
	return false
}

// skipSQLNoise returns s without leading whitespace, "--" and "/* */"
// comments and "(".
func skipSQLNoise(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\r\n\f\v(")
		switch {
		case strings.HasPrefix(s, "--"):
			i := strings.IndexByte(s, '\n')
			if i < 0 {
				return ""
			}
			s = s[i+1:]
		case strings.HasPrefix(s, "/*"):
			i := strings.Index(s[2:], "*/")
			if i < 0 {
				return ""
			}
			s = s[2+i+2:]
		default:
			return s
		}
	}
}

func isSQLWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// oneEditApart reports whether a and b differ by one substitution, insertion,
// deletion or swap of two adjacent letters.
func oneEditApart(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la-lb > 1 || lb-la > 1 {
		return false
	}
	i := 0
	for i < la && i < lb && a[i] == b[i] {
		i++
	}
	switch {
	case la == lb:
		if a[i+1:] == b[i+1:] {
			return true
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	case la > lb:
		return a[i+1:] == b[i:]
	default:
		return a[i:] == b[i+1:]
	}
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

	if len(content) == 0 {
		return nil, fmt.Errorf("stdin is empty")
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
	if len(content) == 0 {
		return fmt.Errorf("empty input")
	}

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
