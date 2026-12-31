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

package ast

// OracleTableAlteration holds the options for ALTER TABLE INMEMORY and
// ALTER TABLE FLASHBACK ARCHIVE.
type OracleTableAlteration struct {
	InMemory           []OracleInMemoryClause
	FlashbackArchive   ObjectName
	NoFlashbackArchive bool
}

// OracleInMemoryClause describes a table setting or a column override.
type OracleInMemoryClause struct {
	Disabled     bool
	Compression  string
	Priority     string
	Distribution string
	ServiceScope string
	ServiceName  ObjectName
	Duplication  string
	Columns      []ObjectName
}

func (o *OracleTableAlteration) TokenLiteral() string {
	if len(o.InMemory) > 0 {
		return "INMEMORY"
	}
	return "FLASHBACK ARCHIVE"
}

func (o *OracleTableAlteration) Children() []Node {
	var nodes []Node
	if o.FlashbackArchive.Name != "" {
		nodes = append(nodes, &o.FlashbackArchive)
	}
	for i := range o.InMemory {
		c := &o.InMemory[i]
		if c.ServiceName.Name != "" {
			nodes = append(nodes, &c.ServiceName)
		}
		nodes = appendObjectNodes(nodes, c.Columns)
	}
	return nodes
}

func (w alterWriter) writeOracleAlteration(op *AlterTableOperation) {
	o := op.Oracle
	if o == nil {
		return
	}
	if op.Type == AlterFlashbackArchive {
		if o.NoFlashbackArchive {
			w.kwStr("NO ")
		}
		w.kwStr("FLASHBACK ARCHIVE")
		if o.FlashbackArchive.Name != "" {
			w.str(" ")
			w.writeOracleAlterName(o.FlashbackArchive)
		}
		return
	}
	for i, c := range o.InMemory {
		if i > 0 {
			w.str(" ")
		}
		if c.Disabled {
			w.kwStr("NO ")
		}
		w.kwStr("INMEMORY")
		if c.Compression != "" {
			w.str(" ")
			w.kwStr(c.Compression)
		}
		if c.Priority != "" {
			w.kwStr(" PRIORITY ")
			w.kwStr(c.Priority)
		}
		if c.Distribution != "" || c.ServiceScope != "" || c.ServiceName.Name != "" {
			w.kwStr(" DISTRIBUTE")
			if c.Distribution != "" {
				w.str(" ")
				w.kwStr(c.Distribution)
			}
			if c.ServiceScope != "" {
				w.kwStr(" FOR SERVICE ")
				w.kwStr(c.ServiceScope)
			} else if c.ServiceName.Name != "" {
				w.kwStr(" FOR SERVICE ")
				w.writeOracleAlterName(c.ServiceName)
			}
		}
		if c.Duplication != "" {
			w.str(" ")
			w.kwStr(c.Duplication)
		}
		if len(c.Columns) > 0 {
			w.str(" (")
			for j, col := range c.Columns {
				if j > 0 {
					w.str(", ")
				}
				w.writeOracleAlterName(col)
			}
			w.str(")")
		}
	}
}

func (w alterWriter) writeOracleAlterName(name ObjectName) {
	w.str(QuoteQualifiedNameDots(name.Name, w.st.nq(name.Quote), name.NameDots()))
}
