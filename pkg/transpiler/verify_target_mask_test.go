// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The refusal of an output that the target cannot parse quotes that output.
func TestVerifyTargetMasksCredentials(t *testing.T) {
	err := verifyTarget("CREATE USER u IDENTIFIED BY U&'S3cretPw' x", keywords.DialectClickHouse)
	if err == nil {
		t.Fatal("no error")
	}
	if s := err.Error(); strings.Contains(s, "S3cretPw") {
		t.Errorf("the refusal shows the password: %s", s)
	}
}
