// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestLoadDefaultHonoursEnvConfigPath(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, dialect := range map[string]string{".gosqlx.yml": "mysql", "prod.yml": "sqlserver"} {
		if err := os.WriteFile(name, []byte("validate:\n  dialect: "+dialect+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv(EnvConfigPath, "prod.yml")
	cfg, source, err := LoadDefaultWith(NewWarnings(io.Discard))
	if err != nil || source != "prod.yml" || cfg.Validation.Dialect != "sqlserver" {
		t.Fatalf("source=%q cfg=%+v err=%v", source, cfg, err)
	}

	// A named file that cannot be read is an error, not a fall back.
	t.Setenv(EnvConfigPath, "missing.yml")
	if _, _, err := LoadDefaultWith(NewWarnings(io.Discard)); err == nil || !strings.Contains(err.Error(), "GOSQLX_CONFIG=missing.yml") {
		t.Fatalf("err=%v", err)
	}

	t.Setenv(EnvConfigPath, "")
	if _, source, err := LoadDefaultWith(NewWarnings(io.Discard)); err != nil || source != ".gosqlx.yml" {
		t.Fatalf("source=%q err=%v", source, err)
	}
}
