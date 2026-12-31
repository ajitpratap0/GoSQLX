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

package lsp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/linter/config"
)

// lintConfigFiles loads the .gosqlx.yml that applies to a document: the one the
// gosqlx command would use when run in the document's workspace folder, or in
// its own directory when no folder contains it.
type lintConfigFiles struct {
	// warn tells the user about a file that cannot be used.
	warn func(message string)

	mu      sync.Mutex
	folders []string
	loaded  map[string]*loadedConfig
}

// loadedConfig is the result of reading one version of a file.
type loadedConfig struct {
	size    int64
	modTime time.Time
	cfg     *config.Config
}

// setFolders records the workspace folders the client opened.
func (f *lintConfigFiles) setFolders(p *InitializeParams) {
	uris := make([]string, 0, len(p.WorkspaceFolders)+1)
	for _, w := range p.WorkspaceFolders {
		uris = append(uris, w.URI)
	}
	if len(uris) == 0 {
		uris = append(uris, p.RootURI)
	}
	var folders []string
	for _, uri := range uris {
		if dir := uriPath(uri); dir != "" {
			folders = append(folders, dir)
		}
	}
	if len(folders) == 0 && p.RootPath != "" {
		folders = append(folders, p.RootPath)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.folders = folders
}

// forFile returns the settings for the document at path, which is empty for an
// unsaved document, or nil when there are none. A file is read again when its
// size or modification time changed. One that cannot be used is reported once
// per version, and the document is linted without settings.
func (f *lintConfigFiles) forFile(path string) *config.Config {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	dir := f.project(path)
	if dir == "" {
		return nil
	}
	file := config.Find(dir)
	if file == "" {
		return nil
	}
	var now loadedConfig
	if info, err := os.Stat(file); err == nil {
		now.size, now.modTime = info.Size(), info.ModTime()
	}
	if old := f.loaded[file]; old != nil && old.size == now.size && old.modTime.Equal(now.modTime) {
		return old.cfg
	}
	cfg, err := config.Load(file)
	switch {
	case err != nil:
		f.warn(fmt.Sprintf("Lint settings not applied: %v", err))
	case len(cfg.Warnings) > 0:
		f.warn(fmt.Sprintf("%s: %s", file, strings.Join(cfg.Warnings, "; ")))
	}
	now.cfg = cfg
	if f.loaded == nil {
		f.loaded = make(map[string]*loadedConfig)
	}
	f.loaded[file] = &now
	return cfg
}

// project returns the directory whose settings apply to path: the innermost
// workspace folder that contains it, else its own directory. An unsaved
// document belongs to the first folder.
func (f *lintConfigFiles) project(path string) string {
	if path == "" {
		if len(f.folders) == 0 {
			return ""
		}
		return f.folders[0]
	}
	best := ""
	for _, dir := range f.folders {
		if rel, err := filepath.Rel(dir, path); err == nil && filepath.IsLocal(rel) && len(dir) > len(best) {
			best = dir
		}
	}
	if best == "" {
		return filepath.Dir(path)
	}
	return best
}

// uriPath returns the path of a file: URI, or "" for any other URI.
func uriPath(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" || u.Path == "" {
		return ""
	}
	p := u.Path
	if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:] // /c:/dir
	} else if u.Host != "" && u.Host != "localhost" {
		p = "//" + u.Host + p // a Windows share
	}
	return filepath.FromSlash(p)
}

// handleDidChangeWatchedFiles checks the open documents again when a lint
// configuration file changed.
func (h *Handler) handleDidChangeWatchedFiles(params json.RawMessage) {
	var p DidChangeWatchedFilesParams
	if err := json.Unmarshal(params, &p); err != nil {
		h.server.Logger().Printf("workspace/didChangeWatchedFiles: failed to parse params: %v (raw: %s)", err, truncateForLog(params))
		return
	}
	for _, change := range p.Changes {
		if path.Base(change.URI) == config.DefaultFilename {
			h.dialectMu.Lock()
			h.settings.revision++
			h.dialectMu.Unlock()
			h.revalidateOpenDocuments()
			return
		}
	}
}
