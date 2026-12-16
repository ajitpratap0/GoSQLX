// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package astjson

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// afterTag returns the field name of an astjson:"after=Name" struct tag, or
// "".
func afterTag(tag reflect.StructTag) string {
	name, ok := strings.CutPrefix(tag.Get("astjson"), "after=")
	if !ok {
		return ""
	}
	return name
}

// placeAfterTagged moves each field tagged astjson:"after=Name" to just
// after the field Name, in declaration order, so that a struct whose fields
// are ordered for memory layout keeps the JSON field order it was published
// with. Name must be another field of t.
func placeAfterTagged(fields []field, t reflect.Type) ([]field, error) {
	for i := 0; i < len(fields); i++ {
		if fields[i].after == "" {
			continue
		}
		moved := fields[i]
		rest := slices.Delete(slices.Clone(fields), i, i+1)
		at := slices.IndexFunc(rest, func(f field) bool { return f.name == moved.after })
		if at < 0 {
			return nil, fmt.Errorf("astjson: %s.%s: astjson tag names no field %q", t, moved.name, moved.after)
		}
		fields = slices.Insert(rest, at+1, moved)
		fields[at+1].after = "" // placed; do not move it again
		if at+1 > i {
			i-- // the field now at i has not been looked at
		}
	}
	return fields, nil
}
