// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// OverridingMode is the identity policy in PostgreSQL OVERRIDING ... VALUE.
type OverridingMode uint8

const (
	OverrideDefault OverridingMode = iota
	OverrideSystem
	OverrideUser
)

func (mode OverridingMode) String() string {
	switch mode {
	case OverrideSystem:
		return "SYSTEM"
	case OverrideUser:
		return "USER"
	}
	return ""
}
