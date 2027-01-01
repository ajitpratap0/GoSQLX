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

// sql_alter.go - shared SQL writer for ALTER TABLE, ALTER ROLE, ALTER POLICY
// and ALTER CONNECTOR. AlterStatement.SQL() and the formatter both use it;
// DDLStyle carries the formatter's keyword casing and clause separator.

package ast

// ClickHouseAlterRoleOptions holds the ClickHouse-specific role name list,
// access storage and settings changes.
type ClickHouseAlterRoleOptions struct {
	Names    []Expression // identifiers or string literals
	Cluster  Expression
	RenameTo Expression
	Storage  *Identifier
	Changes  []ClickHouseRoleChange
}

type ClickHouseRoleChange struct {
	Action  string // empty for SETTINGS, otherwise ADD, MODIFY or DROP
	Kind    string // SETTING, SETTINGS, PROFILE or PROFILES
	All     bool   // DROP ALL SETTINGS or DROP ALL PROFILES
	None    bool   // SETTINGS NONE
	Entries []ClickHouseRoleSetting
}

type ClickHouseRoleSetting struct {
	Name           ObjectName
	Value          Expression
	Profile        Expression
	ProfileKeyword bool // PROFILE before a profile named in SETTINGS
	Options        []ClickHouseRoleSettingOption
}

type ClickHouseRoleSettingOption struct {
	Keyword string
	Value   Expression // MIN or MAX bound
	Equals  bool       // bound written with =
}

func ClickHouseRoleSettingKeyword(word string) string {
	switch word {
	case "MIN", "MAX", "READONLY", "WRITABLE", "CONST", "CHANGEABLE_IN_READONLY":
		return word
	}
	return ""
}

func (r *ClickHouseAlterRoleOptions) appendChildren(children []Node) []Node {
	children = appendExprChildren(children, r.Names)
	children = appendExprChild(children, r.Cluster)
	children = appendExprChild(children, r.RenameTo)
	if r.Storage != nil {
		children = append(children, r.Storage)
	}
	for i := range r.Changes {
		for j := range r.Changes[i].Entries {
			entry := &r.Changes[i].Entries[j]
			if entry.Profile != nil {
				children = append(children, entry.Profile)
			} else {
				children = append(children, &entry.Name)
				children = appendExprChild(children, entry.Value)
				for _, opt := range entry.Options {
					children = appendExprChild(children, opt.Value)
				}
			}
		}
	}
	return children
}

func releaseClickHouseAlterRole(r *ClickHouseAlterRoleOptions, mode releaseMode) {
	putExpressions(r.Names, mode)
	releaseExpression(r.Cluster, mode)
	releaseExpression(r.RenameTo, mode)
	for _, change := range r.Changes {
		for _, entry := range change.Entries {
			releaseExpression(entry.Value, mode)
			releaseExpression(entry.Profile, mode)
			for _, opt := range entry.Options {
				releaseExpression(opt.Value, mode)
			}
		}
	}
	*r = ClickHouseAlterRoleOptions{}
}

func (w alterWriter) writeClickHouseAlterRole(r *ClickHouseAlterRoleOptions, ifExists bool) {
	w.kwStr("ALTER ROLE ")
	if ifExists {
		w.kwStr("IF EXISTS ")
	}
	for i, name := range r.Names {
		if i > 0 {
			w.str(", ")
		}
		w.expr(name)
	}
	if r.Cluster != nil {
		w.kwStr(" ON CLUSTER ")
		w.expr(r.Cluster)
	}
	if r.RenameTo != nil {
		w.kwStr(" RENAME TO ")
		w.expr(r.RenameTo)
	}
	if r.Storage != nil {
		w.kwStr(" IN ")
		w.expr(r.Storage)
	}
	for _, change := range r.Changes {
		w.writeClickHouseRoleChange(change)
	}
}

func (w alterWriter) writeClickHouseRoleChange(change ClickHouseRoleChange) {
	w.str(" ")
	switch change.Action {
	case "ADD", "MODIFY", "DROP":
		w.kwStr(change.Action)
		w.str(" ")
	}
	if change.All {
		w.kwStr("ALL ")
	}
	switch change.Kind {
	case "SETTING", "SETTINGS", "PROFILE", "PROFILES":
		w.kwStr(change.Kind)
	}
	if change.None {
		w.kwStr(" NONE")
	}
	for i, entry := range change.Entries {
		if i == 0 {
			w.str(" ")
		} else {
			w.str(", ")
		}
		if entry.Profile != nil {
			if entry.ProfileKeyword {
				w.kwStr("PROFILE ")
			}
			w.expr(entry.Profile)
			continue
		}
		w.objectName(entry.Name)
		if entry.Value != nil {
			w.str(" = ")
			w.expr(entry.Value)
		}
		for _, opt := range entry.Options {
			if keyword := ClickHouseRoleSettingKeyword(opt.Keyword); keyword != "" {
				w.str(" ")
				w.kwStr(keyword)
				if opt.Value != nil {
					if opt.Equals {
						w.str(" = ")
					} else {
						w.str(" ")
					}
					w.expr(opt.Value)
				}
			}
		}
	}
}
